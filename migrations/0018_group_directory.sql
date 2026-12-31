-- Applications store role UUIDs as durable foreign references. This also
-- protects empty custom roles that have no local foreign keys yet.
CREATE FUNCTION dn7_fixed_role_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'A role UUID cannot be changed' USING ERRCODE='check_violation';
END;
$$;
CREATE TRIGGER fixed_role_id BEFORE UPDATE OF id ON roles
    FOR EACH ROW WHEN (OLD.id IS DISTINCT FROM NEW.id) EXECUTE FUNCTION dn7_fixed_role_id();
