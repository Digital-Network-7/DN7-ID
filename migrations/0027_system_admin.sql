-- Renaming the column preserves all values, the partial index and trigger
-- conditions. Stored SQL and PL/pgSQL bodies still refer to fields by name.
ALTER TABLE users RENAME COLUMN owner TO system_admin;

-- Keep the existing trigger bindings and function privileges.
ALTER TRIGGER owner_membership ON users RENAME TO system_admin_membership;
ALTER TRIGGER check_owner_membership ON memberships RENAME TO check_system_admin_membership;
ALTER FUNCTION dn7_owner_membership() RENAME TO dn7_system_admin_membership;
ALTER FUNCTION dn7_check_owner_membership() RENAME TO dn7_check_system_admin_membership;

CREATE OR REPLACE FUNCTION close_stale_appeals() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE appeals SET state='closed',handled_at=now(),due=NULL,link_tag=NULL
     WHERE user_id=NEW.id AND handled_at IS NULL AND verified_contact
       AND (revision IS DISTINCT FROM NEW.auth_version OR NEW.system_admin);
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION dn7_passkey_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.passkey_generation := nextval('passkey_generation');
    IF OLD.system_admin IS DISTINCT FROM NEW.system_admin OR OLD.totp IS DISTINCT FROM NEW.totp
       OR OLD.password_hash IS DISTINCT FROM NEW.password_hash THEN
        UPDATE passkeys SET skip_second=false WHERE user_id=OLD.id AND skip_second;
        IF FOUND THEN
            DELETE FROM sessions WHERE user_id=OLD.id AND passkey_skipped;
            INSERT INTO audit(user_id,action) VALUES(OLD.id,'security.passkey_disabled');
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION dn7_protected(who bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS(SELECT FROM users WHERE id=who AND system_admin) OR dn7_operator(who)
$$;

CREATE OR REPLACE FUNCTION dn7_system_admin_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (TG_OP='INSERT' AND NOT NEW.system_admin) OR (TG_OP='UPDATE' AND OLD.system_admin=NEW.system_admin) THEN
        RETURN NULL;
    END IF;
    IF NEW.system_admin THEN
        INSERT INTO memberships(role_id,user_id)
        SELECT id,NEW.id FROM roles WHERE builtin AND name='系统管理员';
    ELSE
        DELETE FROM memberships WHERE user_id=NEW.id
          AND role_id=(SELECT id FROM roles WHERE builtin AND name='系统管理员');
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_check_system_admin_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    kind text;
BEGIN
    IF TG_OP<>'INSERT' AND EXISTS (SELECT FROM roles WHERE id=OLD.role_id AND builtin AND name='系统管理员')
       AND EXISTS (SELECT FROM users WHERE id=OLD.user_id AND system_admin) THEN
        RAISE EXCEPTION 'Use system administrator assignment' USING ERRCODE='check_violation';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    SELECT name INTO kind FROM roles WHERE id=NEW.role_id AND builtin;
    IF kind IS NULL THEN RETURN NEW; END IF;
    PERFORM id FROM users WHERE id=NEW.user_id AND nullif(totp,'') IS NOT NULL
        AND removed_at IS NULL AND deleting_at IS NULL AND (banned_until IS NULL OR banned_until<=now())
        AND (kind<>'系统管理员' OR (system_admin AND NEW.expires_at IS NULL)) FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid administrator membership' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_guard_admin() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF OLD.system_admin THEN
            RAISE EXCEPTION 'Remove administrator privileges first' USING ERRCODE='check_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP='UPDATE' AND OLD.system_admin AND NOT NEW.system_admin THEN
        PERFORM id FROM roles WHERE builtin AND name='系统管理员' FOR UPDATE;
        IF NOT EXISTS (SELECT FROM users WHERE system_admin AND id<>OLD.id) THEN
            RAISE EXCEPTION 'Cannot remove the last system administrator' USING ERRCODE='check_violation';
        END IF;
    END IF;
    IF (nullif(NEW.totp,'') IS NULL OR NEW.removed_at IS NOT NULL OR NEW.deleting_at IS NOT NULL OR NEW.banned_until>now())
        AND (NEW.system_admin OR (TG_OP='UPDATE' AND dn7_operator(NEW.id))) THEN
        RAISE EXCEPTION 'Administrator must be active and keep an authenticator' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
