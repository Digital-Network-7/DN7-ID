-- Preserve the effective (stored) deadline of every membership. The owner
-- already has a permanent grant, including when an old manual deadline exists.
LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE;
DROP TRIGGER check_owner_membership ON memberships;
ALTER TABLE memberships ALTER COLUMN expires_at DROP EXPRESSION;
ALTER TABLE memberships DROP COLUMN automatic, DROP COLUMN manual, DROP COLUMN manual_expires_at;

CREATE OR REPLACE FUNCTION dn7_mark_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.active_on_write := NEW.expires_at IS NULL OR NEW.expires_at > now();
    RETURN NEW;
END;
$$;

-- Guard only the current owner's permanent membership in the built-in group.
-- On promotion the existing grant may still be temporary or already expired.
CREATE OR REPLACE FUNCTION dn7_check_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND NEW.user_id=OLD.user_id AND NEW.role_id=OLD.role_id
       AND NEW.expires_at IS NULL THEN
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT FROM users u CROSS JOIN roles r
               WHERE u.id=OLD.user_id AND u.owner AND r.id=OLD.role_id AND r.builtin) THEN
        RAISE EXCEPTION 'Cannot change the current owner grant' USING ERRCODE='check_violation';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_owner_membership BEFORE UPDATE OF role_id,user_id,expires_at OR DELETE ON memberships
    FOR EACH ROW EXECUTE FUNCTION dn7_check_owner_membership();

-- The per-statement transition tables also cover bulk expiry and ON CONFLICT.
-- Existing internal clients need one invalidation per affected user.
CREATE OR REPLACE FUNCTION dn7_membership_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        PERFORM dn7_group_delta(who,'{}','{}')
        FROM (SELECT DISTINCT user_id AS who FROM new_rows WHERE active_on_write) affected;
    ELSIF TG_OP='DELETE' THEN
        PERFORM dn7_group_delta(who,'{}','{}')
        FROM (SELECT DISTINCT user_id AS who FROM old_rows WHERE active_on_write) affected;
    ELSE
        PERFORM dn7_group_delta(who,'{}','{}') FROM (
            SELECT DISTINCT user_id AS who
            FROM old_rows o FULL JOIN new_rows n USING(user_id,role_id)
            WHERE coalesce(o.active_on_write,false) <> coalesce(n.active_on_write,false)
               OR (n.active_on_write AND o.expires_at<=now())
        ) affected;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    admins uuid;
    already_active boolean;
BEGIN
    IF (TG_OP='INSERT' AND NOT NEW.owner) OR (TG_OP='UPDATE' AND NEW.owner=OLD.owner) THEN
        RETURN NULL;
    END IF;
    IF NEW.owner THEN
        SELECT id INTO STRICT admins FROM roles WHERE builtin;
        SELECT expires_at IS NULL OR expires_at>now() INTO already_active
        FROM memberships WHERE role_id=admins AND user_id=NEW.id FOR UPDATE;
        INSERT INTO memberships(role_id,user_id) VALUES(admins,NEW.id)
            ON CONFLICT(role_id,user_id) DO UPDATE SET expires_at=NULL
            WHERE memberships.expires_at IS NOT NULL;

        -- New and reactivated grants already emitted groups.changed.
        IF already_active IS NOT TRUE THEN RETURN NULL; END IF;
    END IF;

    -- A departing owner keeps their grant. Both parties must refresh
    -- super_admin even if their effective group list did not change.
    PERFORM dn7_group_delta(NEW.id,'{}','{}');
    RETURN NULL;
END;
$$;
