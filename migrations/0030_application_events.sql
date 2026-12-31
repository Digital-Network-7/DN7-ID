-- A single transactional counter serializes rare control-plane changes, never
-- business requests. Unlike a sequence, visible positions follow commit order.
CREATE TABLE application_clock (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 cursor bigint NOT NULL DEFAULT 0, floor_cursor bigint NOT NULL DEFAULT 0,
 directory_version bigint NOT NULL DEFAULT 0, security_version bigint NOT NULL DEFAULT 0
);
INSERT INTO application_clock DEFAULT VALUES;
CREATE TABLE application_events (
 cursor bigint PRIMARY KEY, id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 application_id text NOT NULL, kind text NOT NULL, data jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX application_events_retention ON application_events(created_at);
CREATE TABLE application_deliveries (
 recipient text NOT NULL REFERENCES clients ON DELETE CASCADE,
 cursor bigint NOT NULL REFERENCES application_events ON DELETE CASCADE,
 state text NOT NULL CHECK (state IN ('waiting','queued','sending','sent','failed')),
 attempt integer NOT NULL DEFAULT 0, due timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(recipient,cursor)
);
CREATE INDEX application_ready ON application_deliveries(due) WHERE state IN ('queued','sending');
CREATE INDEX application_delivery_event ON application_deliveries(cursor);
CREATE TABLE application_instances(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), client_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
 jkt text NOT NULL, label text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now(),
 last_seen timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz,
 UNIQUE(client_id,jkt)
);
CREATE INDEX revoked_application_instances ON application_instances(client_id) WHERE revoked_at IS NOT NULL;
CREATE FUNCTION dn7_application_event(subject_id text, topic text, details jsonb, recipient_id text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE pos bigint;
BEGIN
 UPDATE application_clock SET cursor=cursor+1,
   directory_version=directory_version+(topic LIKE 'application.%' AND topic<>'application.instance_revoked')::integer,
   security_version=security_version+1 WHERE singleton RETURNING cursor INTO pos;
 INSERT INTO application_events(cursor,application_id,kind,data) VALUES(pos,subject_id,topic,details);
 INSERT INTO application_deliveries(recipient,cursor,state)
 SELECT c.id,pos,CASE WHEN webhook IS NOT NULL AND hook_key IS NOT NULL THEN 'queued' ELSE 'waiting' END
 FROM clients c WHERE c.app_type='internal' AND c.debug_parent IS NULL AND NOT c.builtin AND c.enabled
   AND (recipient_id IS NULL OR c.id=recipient_id);
END
$$;
CREATE FUNCTION dn7_application_changed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE topic text;
BEGIN
 IF TG_OP='DELETE' THEN
   IF OLD.app_type='internal' AND OLD.debug_parent IS NULL THEN
     PERFORM dn7_application_event(OLD.id,'application.deleted',jsonb_build_object('security_version',OLD.security_version+1));
   END IF;
   RETURN NULL;
 END IF;
 IF NEW.app_type<>'internal' OR NEW.debug_parent IS NOT NULL OR NEW.version=0 THEN RETURN NULL; END IF;
 topic:=CASE
   WHEN TG_OP='INSERT' OR OLD.version=0 THEN 'application.created'
   WHEN NEW.enabled IS DISTINCT FROM OLD.enabled THEN CASE WHEN NEW.enabled THEN 'application.enabled' ELSE 'application.disabled' END
   WHEN (NEW.secret_hash<>OLD.secret_hash AND NEW.previous_hash IS NULL)
      OR (NEW.builtin AND NEW.security_version<>OLD.security_version) THEN 'application.credentials_revoked'
   WHEN NEW.secret_hash<>OLD.secret_hash THEN 'application.secret_rotated'
   ELSE 'application.updated' END;
 PERFORM dn7_application_event(NEW.id,topic,jsonb_build_object(
    'security_version',NEW.security_version,'version',NEW.version,'min_protocol_version',NEW.min_protocol_version));
 RETURN NULL;
END;
$$;
CREATE TRIGGER application_changed AFTER INSERT OR UPDATE OR DELETE ON clients FOR EACH ROW EXECUTE FUNCTION dn7_application_changed();

CREATE FUNCTION dn7_instance_changed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
 IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR
     (NEW.id,NEW.client_id,NEW.jkt) IS DISTINCT FROM (OLD.id,OLD.client_id,OLD.jkt)
 THEN RAISE EXCEPTION 'immutable application instance'; END IF;
 IF NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL AND EXISTS(SELECT FROM clients WHERE id=NEW.client_id AND debug_parent IS NULL) THEN
   PERFORM dn7_application_event(NEW.client_id,'application.instance_revoked',jsonb_build_object('instance_id',NEW.id,'jkt',NEW.jkt));
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER instance_changed BEFORE UPDATE ON application_instances FOR EACH ROW EXECUTE FUNCTION dn7_instance_changed();

-- Deleting journal history cannot remove identity tombstones or revocations.
CREATE FUNCTION dn7_expire_application_events() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE upto bigint;
BEGIN
 SELECT max(cursor) INTO upto FROM (SELECT cursor FROM application_events
   WHERE created_at<now()-interval '90 days' ORDER BY cursor LIMIT 1000) expired;
 IF upto IS NOT NULL THEN
   UPDATE application_clock SET floor_cursor=greatest(floor_cursor,upto) WHERE singleton;
   DELETE FROM application_events WHERE cursor<=upto;
 END IF;
END;
$$;
REVOKE ALL ON FUNCTION dn7_application_event(text,text,jsonb,text),dn7_expire_application_events() FROM PUBLIC;
