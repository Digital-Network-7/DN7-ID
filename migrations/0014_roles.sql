-- Keep role IDs, application links and user choices across upgrades. Never
-- grant access through a similarly named custom role.
LOCK TABLE users,roles,memberships IN SHARE ROW EXCLUSIVE MODE;
DO $$
DECLARE
    problems text;
    preset record;
    reason text;
BEGIN
    SELECT string_agg(format('%s (%s): %s', expected.code, expected.name,
            CASE WHEN original.id IS NULL THEN 'missing built-in role'
                 ELSE 'name occupied by ' || occupant.code END), ', ')
      INTO problems
      FROM (VALUES ('admin','管理员'), ('maintenance','网站维护')) AS expected(code,name)
      LEFT JOIN roles original ON original.code=expected.code AND original.builtin
      LEFT JOIN roles occupant ON occupant.name=expected.name AND occupant.code<>expected.code
      WHERE original.id IS NULL OR occupant.id IS NOT NULL;
    IF problems IS NOT NULL THEN
        RAISE EXCEPTION 'Cannot restore built-in roles: %', problems;
    END IF;
    UPDATE roles SET name='管理员' WHERE builtin AND code='admin';
    UPDATE roles SET name='网站维护' WHERE builtin AND code='maintenance';

    FOR preset IN SELECT * FROM (VALUES ('developer','开发人员'), ('operator','内容运营'),
            ('support','用户支持'), ('tester','内测用户')) AS seeds(code,name)
    LOOP
        SELECT CASE WHEN bool_or(code=preset.code) THEN 'code_conflict'
                    WHEN bool_or(name=preset.name) THEN 'name_conflict' END
          INTO reason FROM roles WHERE code=preset.code OR name=preset.name;
        IF reason IS NULL THEN
            INSERT INTO roles(code,name) VALUES (preset.code,preset.name);
        ELSE
            INSERT INTO audit(action,target,detail) VALUES ('admin.group.skipped',preset.code,
                jsonb_build_object('name',preset.name,'reason',reason));
        END IF;
    END LOOP;
END;
$$;

CREATE FUNCTION dn7_fixed_role() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF NOT OLD.builtin THEN RETURN OLD; END IF;
    ELSIF NEW.code=OLD.code AND NEW.builtin=OLD.builtin AND (NOT OLD.builtin OR NEW.name=OLD.name) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'Cannot alter a protected role or role code' USING ERRCODE='check_violation';
END;
$$;
CREATE TRIGGER fixed_role BEFORE UPDATE OR DELETE ON roles
    FOR EACH ROW EXECUTE FUNCTION dn7_fixed_role();

-- The existing unique row remains the sole input to all admission checks.
-- Manual deadlines are retained while ownership makes the effective grant
-- permanent. The cleanup job can only expire rows without that protection.
ALTER TABLE memberships RENAME COLUMN expires_at TO manual_expires_at;
ALTER TABLE memberships
    ADD COLUMN manual boolean NOT NULL DEFAULT true,
    ADD COLUMN automatic boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT valid_membership_source CHECK (manual OR (automatic AND manual_expires_at IS NULL));
ALTER TABLE memberships ADD COLUMN expires_at timestamptz GENERATED ALWAYS AS
    (CASE WHEN NOT automatic THEN manual_expires_at END) STORED;
DROP INDEX memberships_expire;
CREATE INDEX memberships_expire ON memberships(expires_at) WHERE expires_at IS NOT NULL;
CREATE UNIQUE INDEX one_automatic_membership ON memberships(automatic) WHERE automatic;

-- Only a change of owner can remove an automatic grant. During the AFTER
-- trigger below the new owner flag is already visible to this check.
CREATE FUNCTION dn7_check_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP<>'INSERT' AND OLD.automatic AND EXISTS (SELECT FROM users WHERE id=OLD.user_id AND owner) THEN
        RAISE EXCEPTION 'Cannot remove the current owner grant' USING ERRCODE='check_violation';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    IF NEW.automatic AND NOT EXISTS (SELECT FROM users u CROSS JOIN roles r
            WHERE u.id=NEW.user_id AND u.owner AND r.id=NEW.role_id AND r.code='admin' AND r.builtin) THEN
        RAISE EXCEPTION 'Invalid owner grant' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_owner_membership BEFORE INSERT OR UPDATE OF automatic,role_id,user_id OR DELETE ON memberships
    FOR EACH ROW EXECUTE FUNCTION dn7_check_owner_membership();

CREATE FUNCTION dn7_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    admins uuid;
BEGIN
    IF TG_OP='INSERT' AND NOT NEW.owner OR TG_OP='UPDATE' AND NEW.owner=OLD.owner THEN
        RETURN NULL;
    END IF;
    SELECT id INTO STRICT admins FROM roles WHERE builtin AND code='admin';
    IF NEW.owner THEN
        INSERT INTO memberships(role_id,user_id,automatic,manual) VALUES(admins,NEW.id,true,false)
            ON CONFLICT(role_id,user_id) DO UPDATE SET automatic=true;
    ELSE
        DELETE FROM memberships WHERE role_id=admins AND user_id=NEW.id AND NOT manual;
        UPDATE memberships SET automatic=false WHERE role_id=admins AND user_id=NEW.id AND automatic;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER owner_membership AFTER INSERT OR UPDATE OF owner ON users
    FOR EACH ROW EXECUTE FUNCTION dn7_owner_membership();

INSERT INTO memberships(role_id,user_id,automatic,manual)
    SELECT r.id,u.id,true,false FROM users u CROSS JOIN roles r
    WHERE u.owner AND r.code='admin' AND r.builtin
    ON CONFLICT(role_id,user_id) DO UPDATE SET automatic=true;
