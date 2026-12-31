-- Multi-admin system authority and scoped DN7-ID operators. Nothing in the
-- old application administrator group confers access to this console.
LOCK TABLE users, roles, memberships, client_roles IN SHARE ROW EXCLUSIVE MODE;
DROP INDEX one_owner;
CREATE INDEX system_admins ON users(id) WHERE owner;
ALTER TABLE users ADD COLUMN banned_by bigint REFERENCES users(id);
DROP INDEX one_builtin_admin;
DROP TRIGGER fixed_role ON roles;
DROP TRIGGER check_owner_membership ON memberships;

DO $$
DECLARE
    legacy uuid;
BEGIN
    IF EXISTS (SELECT FROM roles WHERE name IN ('系统管理员','DN7-ID 管理员')) THEN
        RAISE EXCEPTION 'Rename the custom group 系统管理员 or DN7-ID 管理员 before upgrading';
    END IF;
    IF EXISTS (SELECT FROM users WHERE owner AND (nullif(totp,'') IS NULL
        OR removed_at IS NOT NULL OR deleting_at IS NOT NULL OR banned_until>now()))
       OR (EXISTS (SELECT FROM users) AND NOT EXISTS (SELECT FROM users WHERE owner)) THEN
        RAISE EXCEPTION 'An active system administrator with an authenticator is required';
    END IF;
    SELECT id INTO STRICT legacy FROM roles WHERE builtin;
    -- Internal applications may have saved this UUID outside DN7 ID.
    IF EXISTS (SELECT FROM clients WHERE app_type='internal')
       OR EXISTS (SELECT FROM client_roles WHERE role_id=legacy)
       OR EXISTS (SELECT FROM memberships m JOIN users u ON u.id=m.user_id
                  WHERE m.role_id=legacy AND NOT u.owner) THEN
        UPDATE roles SET builtin=false WHERE id=legacy;
        INSERT INTO roles(name,builtin) VALUES('系统管理员',true);
    ELSE
        UPDATE roles SET name='系统管理员' WHERE id=legacy;
    END IF;
    INSERT INTO roles(name,builtin) VALUES('DN7-ID 管理员',true);
    INSERT INTO memberships(role_id,user_id)
        SELECT r.id,u.id FROM roles r CROSS JOIN users u
        WHERE r.builtin AND r.name='系统管理员' AND u.owner
        ON CONFLICT(role_id,user_id) DO NOTHING;
END $$;
CREATE TRIGGER fixed_role BEFORE INSERT OR UPDATE OR DELETE ON roles
    FOR EACH ROW EXECUTE FUNCTION dn7_fixed_role();

-- Expiry is evaluated on each request, before the cleanup task runs.
CREATE FUNCTION dn7_operator(who bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS(SELECT FROM memberships m JOIN roles r ON r.id=m.role_id
        WHERE m.user_id=who AND r.builtin AND r.name='DN7-ID 管理员'
          AND (m.expires_at IS NULL OR m.expires_at>now()))
$$;
CREATE FUNCTION dn7_protected(who bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS(SELECT FROM users WHERE id=who AND owner) OR dn7_operator(who)
$$;
CREATE OR REPLACE FUNCTION dn7_effective_groups(who bigint)
RETURNS jsonb LANGUAGE sql STABLE AS $$
    SELECT coalesce(jsonb_agg(jsonb_build_object('id',r.id,'name',r.name)
        ORDER BY r.builtin DESC,(r.name='系统管理员') DESC,r.id),'[]'::jsonb)
    FROM memberships m JOIN roles r ON r.id=m.role_id
    WHERE m.user_id=who AND (m.expires_at IS NULL OR m.expires_at>now())
$$;

-- Only changes to users.owner may change the system membership. This
-- includes initial registration, which already verified a bound TOTP.
CREATE OR REPLACE FUNCTION dn7_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (TG_OP='INSERT' AND NOT NEW.owner) OR (TG_OP='UPDATE' AND OLD.owner=NEW.owner) THEN
        RETURN NULL;
    END IF;
    IF NEW.owner THEN
        INSERT INTO memberships(role_id,user_id)
        SELECT id,NEW.id FROM roles WHERE builtin AND name='系统管理员';
    ELSE
        DELETE FROM memberships WHERE user_id=NEW.id
          AND role_id=(SELECT id FROM roles WHERE builtin AND name='系统管理员');
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_check_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    kind text;
BEGIN
    IF TG_OP<>'INSERT' AND EXISTS (SELECT FROM roles WHERE id=OLD.role_id AND builtin AND name='系统管理员')
       AND EXISTS (SELECT FROM users WHERE id=OLD.user_id AND owner) THEN
        RAISE EXCEPTION 'Use system administrator assignment' USING ERRCODE='check_violation';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    SELECT name INTO kind FROM roles WHERE id=NEW.role_id AND builtin;
    IF kind IS NULL THEN RETURN NEW; END IF;
    PERFORM id FROM users WHERE id=NEW.user_id AND nullif(totp,'') IS NOT NULL
        AND removed_at IS NULL AND deleting_at IS NULL AND (banned_until IS NULL OR banned_until<=now())
        AND (kind<>'系统管理员' OR (owner AND NEW.expires_at IS NULL)) FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid administrator membership' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_owner_membership BEFORE INSERT OR UPDATE OF role_id,user_id,expires_at OR DELETE ON memberships
    FOR EACH ROW EXECUTE FUNCTION dn7_check_owner_membership();

-- Serialize concurrent administrator departures on a permanent row.
CREATE FUNCTION dn7_guard_admin() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF OLD.owner THEN
            RAISE EXCEPTION 'Remove administrator privileges first' USING ERRCODE='check_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP='UPDATE' AND OLD.owner AND NOT NEW.owner THEN
        PERFORM id FROM roles WHERE builtin AND name='系统管理员' FOR UPDATE;
        IF NOT EXISTS (SELECT FROM users WHERE owner AND id<>OLD.id) THEN
            RAISE EXCEPTION 'Cannot remove the last system administrator' USING ERRCODE='check_violation';
        END IF;
    END IF;
    IF (nullif(NEW.totp,'') IS NULL OR NEW.removed_at IS NOT NULL OR NEW.deleting_at IS NOT NULL OR NEW.banned_until>now())
        AND (NEW.owner OR (TG_OP='UPDATE' AND dn7_operator(NEW.id))) THEN
        RAISE EXCEPTION 'Administrator must be active and keep an authenticator' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_admin BEFORE INSERT OR UPDATE OF owner,totp,banned_until,removed_at,deleting_at OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION dn7_guard_admin();
