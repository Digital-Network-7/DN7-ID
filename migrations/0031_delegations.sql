-- One source login = one token family. A refresh rotates the digest, not the
-- family. A new login always gets a new family and cannot revive old bindings.
CREATE TABLE delegation_sources(
 family uuid PRIMARY KEY REFERENCES access_tokens(family) ON DELETE CASCADE,
 client_id text NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
 session_id text NOT NULL CHECK (length(session_id) BETWEEN 16 AND 128),
 generation bigint NOT NULL CHECK (generation>0),
 ended_at timestamptz,
 UNIQUE(client_id,session_id,generation)
);
CREATE TABLE delegation_links(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
 source_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
 target_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
 debug boolean NOT NULL, blocked boolean NOT NULL DEFAULT false,
 generation bigint NOT NULL DEFAULT 1, changed_at timestamptz NOT NULL DEFAULT now(),
 established_at timestamptz,
 UNIQUE(user_id,source_id,target_id,debug), CHECK(source_id<>target_id)
);
CREATE INDEX delegation_source_links ON delegation_links(source_id);
CREATE INDEX delegation_target_links ON delegation_links(target_id);
CREATE TABLE delegations(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 link uuid NOT NULL REFERENCES delegation_links ON DELETE CASCADE,
 family uuid NOT NULL REFERENCES delegation_sources ON DELETE CASCADE,
 source_id text NOT NULL, target_id text NOT NULL, debug boolean NOT NULL,
 origin text NOT NULL, protocol_version integer NOT NULL,
 epochs bigint[] NOT NULL, generation bigint NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(family,link,origin)
);
CREATE INDEX delegation_by_link ON delegations(link);
CREATE INDEX delegation_by_source ON delegations(source_id);
CREATE INDEX delegation_by_target ON delegations(target_id);

-- No credential or user identifier is copied to the directory stream.
CREATE FUNCTION dn7_delegation_ended() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
 IF NOT OLD.debug THEN
   PERFORM dn7_application_event(OLD.source_id,'delegation.revoked',jsonb_build_object('delegation_id',OLD.id),OLD.target_id);
 END IF;
 RETURN NULL;
END;
$$;
CREATE TRIGGER delegation_ended AFTER DELETE ON delegations FOR EACH ROW EXECUTE FUNCTION dn7_delegation_ended();

CREATE FUNCTION dn7_delegation_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (OLD.manual_origins,OLD.callbacks,OLD.source_verify_url,OLD.debug_verify_url,OLD.login_enabled)
    IS DISTINCT FROM (NEW.manual_origins,NEW.callbacks,NEW.source_verify_url,NEW.debug_verify_url,NEW.login_enabled)
    AND NEW.security_version=OLD.security_version THEN
    NEW.security_version:=OLD.security_version+1;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER service_boundary BEFORE UPDATE ON clients FOR EACH ROW EXECUTE FUNCTION dn7_delegation_policy();
CREATE FUNCTION dn7_delegation_policy_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM delegations WHERE (source_id=coalesce(NEW.debug_parent,NEW.id) OR target_id=coalesce(NEW.debug_parent,NEW.id))
   AND (NEW.debug_parent IS NULL OR debug);
 RETURN NULL;
END;
$$;
CREATE TRIGGER service_boundary_changed AFTER UPDATE ON clients FOR EACH ROW WHEN (OLD.security_version<>NEW.security_version)
 EXECUTE FUNCTION dn7_delegation_policy_changed();
