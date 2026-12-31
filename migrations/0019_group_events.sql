-- A group notification invalidates business permissions. Only a change in the
-- client's admission decision invalidates access. Existing outbox rows stay put.
-- This flag is only for notification bookkeeping. Authorization queries always
-- use expires_at > now(), even before the cleanup worker runs.
ALTER TABLE memberships ADD COLUMN active_on_write boolean NOT NULL DEFAULT true;
CREATE FUNCTION dn7_mark_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.active_on_write := NEW.automatic OR NEW.manual_expires_at IS NULL OR NEW.manual_expires_at > now();
    RETURN NEW;
END;
$$;
CREATE TRIGGER membership_mark BEFORE INSERT OR UPDATE ON memberships
    FOR EACH ROW EXECUTE FUNCTION dn7_mark_membership();

-- Compare the rule before and after this change. Only evaluate affected
-- any/all policies. Open applications never need a second notification.
CREATE FUNCTION dn7_group_delta(who bigint, added uuid[], lost uuid[])
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT c.id,who,'groups.changed','{}',CASE WHEN c.webhook IS NULL THEN 'waiting' ELSE 'queued' END
    FROM grants g JOIN clients c ON c.id=g.client_id
    WHERE g.user_id=who AND g.revoked_at IS NULL AND c.enabled AND c.app_type='internal';

    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT c.id,who,'access.changed','{}',CASE WHEN c.webhook IS NULL THEN 'waiting' ELSE 'queued' END
    FROM grants g JOIN clients c ON c.id=g.client_id
    JOIN users u ON u.id=g.user_id
    CROSS JOIN LATERAL (
        SELECT count(*) AS required,
            count(*) FILTER (WHERE cr.role_id=ANY(lost) OR
                (m.user_id IS NOT NULL AND NOT cr.role_id=ANY(added))) AS previous,
            count(m.user_id) AS current_matches
        FROM client_roles cr
        LEFT JOIN memberships m ON m.role_id=cr.role_id AND m.user_id=who
            AND (m.expires_at IS NULL OR m.expires_at>now())
        WHERE cr.client_id=c.id
    ) AS n
    WHERE g.user_id=who AND g.revoked_at IS NULL AND c.enabled AND c.app_type='internal'
        AND c.policy IN ('any','all')
        AND u.removed_at IS NULL AND u.deleting_at IS NULL
        AND (u.banned_until IS NULL OR u.banned_until<=now())
        AND EXISTS (SELECT FROM client_roles cr WHERE cr.client_id=c.id
                    AND cr.role_id=ANY(added || lost))
        AND CASE c.policy WHEN 'any' THEN (n.previous>0) <> (n.current_matches>0)
                 ELSE (n.previous=n.required) <> (n.current_matches=n.required) END;
END;
$$;

-- Process one user's changes together, particularly when multiple required
-- memberships expire in a single maintenance pass. Empty transition tables
-- (including those of ON CONFLICT) produce no events.
DROP TRIGGER group_change ON memberships;
CREATE OR REPLACE FUNCTION dn7_membership_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    delta record;
BEGIN
    IF TG_OP='INSERT' THEN
        FOR delta IN SELECT user_id, array_agg(role_id) AS ids FROM new_rows
                     WHERE active_on_write GROUP BY user_id LOOP
            PERFORM dn7_group_delta(delta.user_id,delta.ids,'{}');
        END LOOP;
    ELSIF TG_OP='DELETE' THEN
        FOR delta IN SELECT user_id, array_agg(role_id) AS ids FROM old_rows
                     WHERE active_on_write GROUP BY user_id LOOP
            PERFORM dn7_group_delta(delta.user_id,'{}',delta.ids);
        END LOOP;
    ELSE
        FOR delta IN
            WITH changed AS (
                SELECT user_id,role_id,coalesce(n.active_on_write,false) AS joined
                FROM old_rows o FULL JOIN new_rows n USING(user_id,role_id)
                WHERE coalesce(o.active_on_write,false) <> coalesce(n.active_on_write,false)
                   OR (n.active_on_write AND o.expires_at<=now())
            )
            SELECT user_id,
                coalesce(array_agg(role_id) FILTER (WHERE joined),'{}') AS added,
                coalesce(array_agg(role_id) FILTER (WHERE NOT joined),'{}') AS lost
            FROM changed GROUP BY user_id
        LOOP
            PERFORM dn7_group_delta(delta.user_id,delta.added,delta.lost);
        END LOOP;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER membership_inserted AFTER INSERT ON memberships REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION dn7_membership_change();
CREATE TRIGGER membership_updated AFTER UPDATE ON memberships REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION dn7_membership_change();
CREATE TRIGGER membership_deleted AFTER DELETE ON memberships REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION dn7_membership_change();

CREATE OR REPLACE FUNCTION dn7_group_renamed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT g.client_id,m.user_id,'groups.changed','{}',
           CASE WHEN c.webhook IS NULL THEN 'waiting' ELSE 'queued' END
    FROM memberships m
    JOIN grants g ON g.user_id=m.user_id AND g.revoked_at IS NULL
    JOIN clients c ON c.id=g.client_id AND c.app_type='internal' AND c.enabled
    WHERE m.role_id=NEW.id AND (m.expires_at IS NULL OR m.expires_at>now());
    RETURN NULL;
END;
$$;

-- Rescheduling a running ban or a pending deletion leaves the decision unchanged.
CREATE OR REPLACE FUNCTION dn7_user_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.removed_at IS NOT NULL THEN RETURN NEW; END IF;
  IF (NEW.banned_until IS DISTINCT FROM OLD.banned_until
      AND NOT coalesce(NEW.banned_until > now() AND OLD.banned_until > now(),false))
     OR (NEW.deleting_at IS NULL) <> (OLD.deleting_at IS NULL) THEN
    PERFORM dn7_event(NEW.id,'access.changed');
  END IF;
  IF NEW.username IS DISTINCT FROM OLD.username OR NEW.nickname IS DISTINCT FROM OLD.nickname OR NEW.avatar IS DISTINCT FROM OLD.avatar OR NEW.email IS DISTINCT FROM OLD.email THEN
    PERFORM dn7_event(NEW.id,'profile.updated');
  END IF;
  RETURN NEW;
END;
$$;

-- The existing user-change trigger notifies on clearing the ban, whether
-- performed by an administrator or the expiry worker. Ban history stays in audit.
CREATE INDEX expiring_bans ON users(banned_until) WHERE banned_until IS NOT NULL;
