-- The UUID is the only group identifier. Keep existing UUIDs and all links.
-- The 0023 migration has already reduced built-ins to the administrator.
CREATE OR REPLACE FUNCTION dn7_fixed_role() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF NOT OLD.builtin THEN RETURN OLD; END IF;
    ELSIF TG_OP='INSERT' THEN
        IF NOT NEW.builtin THEN RETURN NEW; END IF;
    ELSIF NEW.builtin=OLD.builtin AND (NOT OLD.builtin OR NEW.name=OLD.name) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'Cannot change the built-in administrator group' USING ERRCODE='check_violation';
END;
$$;

CREATE OR REPLACE FUNCTION dn7_effective_groups(who bigint)
RETURNS jsonb LANGUAGE sql STABLE AS $$
    SELECT coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'name', r.name)
        ORDER BY r.id), '[]'::jsonb)
    FROM memberships m JOIN roles r ON r.id=m.role_id
    WHERE m.user_id=who AND (m.expires_at IS NULL OR m.expires_at>now())
$$;

ALTER TABLE roles DROP COLUMN code;
