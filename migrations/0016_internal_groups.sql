-- Login policy counts only the client's rules. Group claims describe the user.
-- Both stable queries see the same snapshot as the calling token lookup.
CREATE FUNCTION dn7_admission_counts(app text, who bigint)
RETURNS TABLE(required bigint, matched bigint) LANGUAGE sql STABLE AS $$
    SELECT count(*), count(m.user_id)
    FROM client_roles cr
    LEFT JOIN memberships m ON m.role_id=cr.role_id AND m.user_id=who
        AND (m.expires_at IS NULL OR m.expires_at>now())
    WHERE cr.client_id=app
$$;

CREATE FUNCTION dn7_effective_groups(who bigint)
RETURNS jsonb LANGUAGE sql STABLE AS $$
    SELECT coalesce(jsonb_agg(jsonb_build_object(
        'id', r.id, 'code', r.code, 'name', r.name
    ) ORDER BY r.code COLLATE "C"), '[]'::jsonb)
    FROM memberships m JOIN roles r ON r.id=m.role_id
    WHERE m.user_id=who AND (m.expires_at IS NULL OR m.expires_at>now())
$$;

-- All current internal grants can observe the change, including open apps
-- with no client_roles. dn7_event filters revoked grants and external apps.
CREATE OR REPLACE FUNCTION dn7_membership_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM dn7_event(coalesce(NEW.user_id, OLD.user_id), 'access.changed');
    RETURN NULL;
END;
$$;

-- A rename affects the returned name even though the group ID stays fixed.
-- Queue the affected grants as a set, without embedding any role data.
CREATE FUNCTION dn7_group_renamed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT g.client_id,m.user_id,'access.changed','{}',
           CASE WHEN c.enabled AND c.webhook IS NOT NULL THEN 'queued' ELSE 'waiting' END
    FROM memberships m
    JOIN grants g ON g.user_id=m.user_id AND g.revoked_at IS NULL
    JOIN clients c ON c.id=g.client_id AND c.app_type='internal'
    WHERE m.role_id=NEW.id AND (m.expires_at IS NULL OR m.expires_at>now());
    RETURN NULL;
END;
$$;
CREATE TRIGGER group_renamed AFTER UPDATE OF name ON roles
    FOR EACH ROW WHEN (OLD.name IS DISTINCT FROM NEW.name)
    EXECUTE FUNCTION dn7_group_renamed();
