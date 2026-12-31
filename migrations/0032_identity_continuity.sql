-- Keep durable contact obligations independent from source/grant lifetimes.
CREATE TABLE delegation_receivers(
    user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    target_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
    PRIMARY KEY(user_id,target_id)
);
CREATE INDEX delegation_receivers_target ON delegation_receivers(target_id);
INSERT INTO delegation_receivers SELECT DISTINCT user_id,target_id FROM delegation_links
    WHERE NOT debug AND established_at IS NOT NULL;
CREATE FUNCTION dn7_delegation_receiver() RETURNS trigger LANGUAGE plpgsql
    SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
    IF NOT NEW.debug AND NEW.established_at IS NOT NULL THEN
        INSERT INTO delegation_receivers(user_id,target_id) VALUES(NEW.user_id,NEW.target_id)
            ON CONFLICT DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER store_delegation_receiver AFTER INSERT OR UPDATE OF established_at ON delegation_links
    FOR EACH ROW EXECUTE FUNCTION dn7_delegation_receiver();

-- The deployment's signing identity encrypts each managed instance key.
-- Restarting a deployment must not create an additional registration.
CREATE TABLE managed_instance_keys (
    slot text PRIMARY KEY, epoch bigint NOT NULL, encrypted text NOT NULL
);
CREATE FUNCTION dn7_managed_reset() RETURNS trigger LANGUAGE plpgsql
    SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
    DELETE FROM managed_instance_keys WHERE epoch<NEW.security_version;
    UPDATE application_instances SET revoked_at=now() WHERE client_id=NEW.id AND revoked_at IS NULL;
    RETURN NULL;
END;
$$;
CREATE TRIGGER managed_reset AFTER UPDATE ON clients FOR EACH ROW
    WHEN (NEW.builtin AND OLD.security_version<>NEW.security_version) EXECUTE FUNCTION dn7_managed_reset();

-- Preserve catch-up history for suspended applications. No webhook while suspended.
CREATE OR REPLACE FUNCTION dn7_application_event(subject_id text, topic text, details jsonb, recipient_id text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE pos bigint;
BEGIN
 UPDATE application_clock SET cursor=cursor+1,
   directory_version=directory_version+(topic LIKE 'application.%' AND topic<>'application.instance_revoked')::integer,
   security_version=security_version+(topic LIKE 'application.%')::integer WHERE singleton RETURNING cursor INTO pos;
 INSERT INTO application_events(cursor,application_id,kind,data) VALUES(pos,subject_id,topic,details);
 INSERT INTO application_deliveries(recipient,cursor,state)
 SELECT c.id,pos,CASE WHEN c.enabled AND webhook IS NOT NULL AND hook_key IS NOT NULL THEN 'queued' ELSE 'waiting' END
 FROM clients c WHERE c.app_type='internal' AND c.debug_parent IS NULL AND NOT c.builtin
   AND (recipient_id IS NULL OR c.id=recipient_id);
END
$$;

-- A debug-only change advances the debug credential, never the parent.
CREATE OR REPLACE FUNCTION dn7_registry_guard() RETURNS trigger LANGUAGE plpgsql
    SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.builtin OR NEW.id='dn7_identity' THEN RAISE EXCEPTION 'reserved identity'; END IF;
        IF NEW.debug_parent IS NULL THEN
            INSERT INTO application_registry(id,service_key,internal) VALUES(NEW.id,NEW.service_key,NEW.app_type='internal');
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='DELETE' THEN
        IF OLD.builtin THEN RAISE EXCEPTION 'protected identity'; END IF;
        IF OLD.debug_parent IS NULL THEN
            UPDATE application_registry SET deleted_at=now() WHERE id=OLD.id;
        END IF;
        RETURN OLD;
    END IF;
    IF (NEW.id,NEW.service_key,NEW.builtin,NEW.debug_parent) IS DISTINCT FROM (OLD.id,OLD.service_key,OLD.builtin,OLD.debug_parent)
       OR (OLD.builtin AND (to_jsonb(NEW)-ARRAY['security_version','version','changed_at']) IS DISTINCT FROM
                           (to_jsonb(OLD)-ARRAY['security_version','version','changed_at'])) THEN
        RAISE EXCEPTION 'protected identity';
    END IF;
    NEW.changed_at:=clock_timestamp();
    IF NEW.security_version<OLD.security_version THEN RAISE EXCEPTION 'invalid security version'; END IF;
    IF (NEW.enabled,NEW.can_call,NEW.can_provide,NEW.min_protocol_version,NEW.protocol_version,NEW.api_url,CASE WHEN NEW.api_url='' THEN NEW.home END)
        IS DISTINCT FROM (OLD.enabled,OLD.can_call,OLD.can_provide,OLD.min_protocol_version,OLD.protocol_version,OLD.api_url,CASE WHEN OLD.api_url='' THEN OLD.home END)
        THEN NEW.security_version:=OLD.security_version+1; END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION dn7_delegation_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (OLD.manual_origins,OLD.callbacks,OLD.source_verify_url,OLD.login_enabled)
    IS DISTINCT FROM (NEW.manual_origins,NEW.callbacks,NEW.source_verify_url,NEW.login_enabled)
    AND NEW.security_version=OLD.security_version THEN
    NEW.security_version:=OLD.security_version+1;
 END IF;
 RETURN NEW;
END;
$$;

CREATE FUNCTION dn7_debug_mapping_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE clients SET security_version=security_version+1,version=version+1
        WHERE debug_parent=NEW.id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER debug_mapping_changed AFTER UPDATE ON clients FOR EACH ROW
    WHEN (NEW.debug_parent IS NULL AND (NEW.debug_api_url,NEW.debug_verify_url)
          IS DISTINCT FROM (OLD.debug_api_url,OLD.debug_verify_url)) EXECUTE FUNCTION dn7_debug_mapping_changed();
REVOKE ALL ON FUNCTION dn7_delegation_receiver(),dn7_managed_reset(),dn7_debug_mapping_changed() FROM PUBLIC;
