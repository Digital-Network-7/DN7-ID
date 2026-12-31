-- Keep the original administrator UUID, including automatic owner grants.
-- SQLx records installed_on and the presets' created_at with the same
-- transaction timestamp. A later recreation is a custom group, even when
-- both its name and old code happen to be identical.
LOCK TABLE roles, memberships, client_roles IN SHARE ROW EXCLUSIVE MODE;
DROP TRIGGER fixed_role ON roles;

DO $$
DECLARE
    seeded_at timestamptz;
BEGIN
    IF NOT EXISTS (SELECT FROM roles WHERE builtin AND code='admin') THEN
        RAISE EXCEPTION 'Missing administrator group';
    END IF;
    IF to_regclass('_sqlx_migrations') IS NOT NULL THEN
        SELECT installed_on INTO seeded_at FROM _sqlx_migrations WHERE version=14 AND success;
    END IF;
    DELETE FROM roles r
    WHERE ((r.builtin AND r.code='maintenance' AND r.name='网站维护')
        OR (NOT r.builtin AND r.created_at=seeded_at
            AND (r.code,r.name) IN (('developer','开发人员'),('operator','内容运营'),
                                    ('support','用户支持'),('tester','内测用户'))
            AND NOT EXISTS (SELECT FROM audit WHERE action='admin.group.skipped' AND target=r.code)))
      AND NOT EXISTS (SELECT FROM memberships WHERE role_id=r.id)
      AND NOT EXISTS (SELECT FROM client_roles WHERE role_id=r.id);
END;
$$;

-- Keep referenced maintenance groups, with all memberships and links intact.
UPDATE roles SET builtin=false WHERE builtin AND code='maintenance';
CREATE UNIQUE INDEX one_builtin_admin ON roles (builtin) WHERE builtin;

-- Older relying parties validate a nonempty code. Preserve existing values
-- and derive it exclusively from the generated UUID on new inserts.
CREATE OR REPLACE FUNCTION dn7_fixed_role() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NOT NEW.builtin THEN
            NEW.code := NEW.id::text;
            RETURN NEW;
        END IF;
    ELSIF TG_OP='DELETE' THEN
        IF NOT OLD.builtin THEN RETURN OLD; END IF;
    ELSIF NEW.code=OLD.code AND NEW.builtin=OLD.builtin AND (NOT OLD.builtin OR NEW.name=OLD.name) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'Cannot alter a protected group or compatibility field' USING ERRCODE='check_violation';
END;
$$;
CREATE TRIGGER fixed_role BEFORE INSERT OR UPDATE OR DELETE ON roles
    FOR EACH ROW EXECUTE FUNCTION dn7_fixed_role();

CREATE OR REPLACE FUNCTION dn7_check_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP<>'INSERT' AND OLD.automatic AND EXISTS (SELECT FROM users WHERE id=OLD.user_id AND owner) THEN
        RAISE EXCEPTION 'Cannot remove the current owner grant' USING ERRCODE='check_violation';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    IF NEW.automatic AND NOT EXISTS (SELECT FROM users u CROSS JOIN roles r
            WHERE u.id=NEW.user_id AND u.owner AND r.id=NEW.role_id AND r.builtin) THEN
        RAISE EXCEPTION 'Invalid owner grant' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_owner_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    admins uuid;
BEGIN
    IF TG_OP='INSERT' AND NOT NEW.owner OR TG_OP='UPDATE' AND NEW.owner=OLD.owner THEN
        RETURN NULL;
    END IF;
    SELECT id INTO STRICT admins FROM roles WHERE builtin;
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
