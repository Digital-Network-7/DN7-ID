-- The migration owner can supply a verified old client ID → service key map.
-- Do not infer identity from the display name, icon or the callback host.
DROP VIEW live_clients;
DROP TRIGGER debug_parent_changed ON clients;
DROP INDEX official_app_name;
ALTER TABLE clients
    ADD COLUMN service_key text,
    ADD COLUMN builtin boolean NOT NULL DEFAULT false,
    ADD COLUMN login_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN can_call boolean NOT NULL DEFAULT false,
    ADD COLUMN can_provide boolean NOT NULL DEFAULT false,
    ADD COLUMN api_url text NOT NULL DEFAULT '',
    ADD COLUMN debug_api_url text NOT NULL DEFAULT '',
    ADD COLUMN source_verify_url text NOT NULL DEFAULT '',
    ADD COLUMN debug_verify_url text NOT NULL DEFAULT '',
    ADD COLUMN manual_origins text[] NOT NULL DEFAULT '{}',
    ADD COLUMN capabilities text[] NOT NULL DEFAULT '{}',
    ADD COLUMN protocol_version integer NOT NULL DEFAULT 1,
    ADD COLUMN min_protocol_version integer NOT NULL DEFAULT 1,
    ADD COLUMN security_version bigint NOT NULL DEFAULT 1,
    ADD COLUMN changed_at timestamptz NOT NULL DEFAULT now(),
    ADD CONSTRAINT protocol_range CHECK (min_protocol_version BETWEEN 1 AND protocol_version AND protocol_version<=65535);
DO $mapping$
DECLARE mapping jsonb := COALESCE(NULLIF(current_setting('dn7.application_keys', true),''),'{}')::jsonb;
BEGIN
    IF jsonb_typeof(mapping)<>'object' OR EXISTS(
       SELECT FROM jsonb_each_text(mapping) m WHERE NOT EXISTS (
         SELECT FROM clients c WHERE c.id=m.key AND c.app_type='internal' AND c.debug_parent IS NULL
       ) OR m.value IS NULL OR m.value !~ '^[a-z][a-z0-9-]{2,31}$'
    ) THEN RAISE EXCEPTION 'invalid DN7_APPLICATION_KEYS mapping'; END IF;
    UPDATE clients SET service_key=coalesce(mapping->>id,'app-'||left(md5(id),28)),
        name=CASE mapping->>id WHEN 'drive' THEN 'DN7-Drive' WHEN 'dist' THEN 'DN7-Distribution' ELSE btrim(name) END
        WHERE debug_parent IS NULL AND app_type='internal';
    IF EXISTS(SELECT FROM clients WHERE debug_parent IS NULL GROUP BY lower(btrim(name)) HAVING count(*)>1)
        OR EXISTS(SELECT FROM clients WHERE debug_parent IS NULL AND lower(btrim(name)) IN ('dn7-id','')) THEN
        RAISE EXCEPTION 'duplicate or reserved name: resolve with deploy/check_applications.sql before upgrading';
    END IF;
    UPDATE clients c SET name=p.name FROM clients p WHERE c.debug_parent=p.id;
END
$mapping$;
ALTER TABLE clients DROP COLUMN product;
ALTER TABLE clients ADD CONSTRAINT registered_key CHECK (
    CASE WHEN builtin THEN id='dn7_identity' AND name='DN7-ID' AND service_key='id' AND app_type='internal'
        AND enabled AND NOT login_enabled AND debug_parent IS NULL AND can_call AND can_provide
    WHEN app_type='internal' AND debug_parent IS NULL THEN service_key IS NOT NULL AND service_key ~ '^[a-z][a-z0-9-]{2,31}$'
    ELSE service_key IS NULL END);
CREATE UNIQUE INDEX official_app_name ON clients(lower(btrim(name))) WHERE debug_parent IS NULL;
CREATE UNIQUE INDEX official_service ON clients(service_key) WHERE service_key IS NOT NULL;
-- The built-in identity never accepts a human-supplied secret. The issuer
-- supplies its own URL on output, including standalone installations.
INSERT INTO clients(id,service_key,builtin,name,secret_hash,home,callbacks,policy,enabled,app_type,login_enabled,can_call,can_provide,capabilities)
VALUES ('dn7_identity','id',true,'DN7-ID','!','', '{}','open',true,'internal',false,true,true,ARRAY['identity']);
CREATE TABLE application_registry(
    id text PRIMARY KEY, service_key text UNIQUE, internal boolean NOT NULL, deleted_at timestamptz
);
INSERT INTO application_registry(id,service_key,internal)
SELECT id,service_key,app_type='internal' FROM clients WHERE debug_parent IS NULL;
CREATE FUNCTION dn7_registry_guard() RETURNS trigger LANGUAGE plpgsql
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
    IF (NEW.enabled,NEW.can_call,NEW.can_provide,NEW.min_protocol_version,NEW.protocol_version,NEW.api_url,NEW.debug_api_url)
        IS DISTINCT FROM (OLD.enabled,OLD.can_call,OLD.can_provide,OLD.min_protocol_version,OLD.protocol_version,OLD.api_url,OLD.debug_api_url)
        THEN NEW.security_version:=OLD.security_version+1; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER registry_guard BEFORE INSERT OR UPDATE OR DELETE ON clients FOR EACH ROW EXECUTE FUNCTION dn7_registry_guard();

CREATE VIEW live_clients AS
    SELECT c.* FROM clients c WHERE c.enabled AND c.login_enabled AND (c.debug_parent IS NULL OR (
        c.debug_until>now() AND EXISTS (SELECT FROM clients p WHERE p.id=c.debug_parent AND p.enabled
                AND p.login_enabled AND p.app_type='internal' AND p.debug_parent IS NULL)
    ));
CREATE OR REPLACE FUNCTION dn7_debug_parent_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE child text;
BEGIN
    UPDATE clients SET name=NEW.name,icon=NEW.icon,accent=NEW.accent,description=NEW.description,version=version+1
        WHERE debug_parent=NEW.id RETURNING id INTO child;
    IF child IS NOT NULL AND (NOT NEW.enabled OR NOT NEW.login_enabled) THEN
        DELETE FROM access_tokens WHERE client_id=child;
        DELETE FROM app_sessions WHERE client_id=child;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER debug_parent_changed AFTER UPDATE OF name,icon,accent,description,enabled,login_enabled ON clients
    FOR EACH ROW WHEN (NEW.debug_parent IS NULL AND
      (NEW.enabled,NEW.login_enabled,NEW.name,NEW.icon,NEW.accent,NEW.description) IS DISTINCT FROM
      (OLD.enabled,OLD.login_enabled,OLD.name,OLD.icon,OLD.accent,OLD.description))
    EXECUTE FUNCTION dn7_debug_parent_changed();

CREATE OR REPLACE FUNCTION dn7_event(who bigint, topic text, details text DEFAULT '{}', affected text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT g.client_id,who,topic,details,CASE WHEN c.enabled AND c.webhook IS NOT NULL THEN 'queued' ELSE 'waiting' END
    FROM grants g JOIN clients c ON g.client_id=c.id
    WHERE g.user_id=who AND c.app_type='internal' AND c.debug_parent IS NULL AND g.revoked_at IS NULL
      AND (affected IS NULL OR g.client_id=affected);
    IF topic='account.removed' THEN
        INSERT INTO outbox(user_id,kind,payload,state)
        SELECT who,topic,json_build_object('manual',true,'client_id',c.id,'name',c.name,
            'subject',p.subject)::text,'waiting'
        FROM grants g JOIN clients c ON c.id=g.client_id
        JOIN pairwise_subjects p ON p.user_id=g.user_id AND p.sector=c.sector
        WHERE g.user_id=who AND c.app_type='authorized'
          AND (affected IS NULL OR g.client_id=affected);
    END IF;
END;
$$;
