-- Each login has its own sid. device is descriptive and may repeat.
ALTER TABLE sessions DROP CONSTRAINT sessions_user_id_device_key;
CREATE INDEX sessions_user_seen ON sessions(user_id,last_seen DESC);
ALTER TABLE sessions ADD COLUMN authenticated_at timestamptz;
UPDATE sessions SET authenticated_at=created_at;
ALTER TABLE sessions ALTER COLUMN authenticated_at SET NOT NULL,
    ALTER COLUMN authenticated_at SET DEFAULT now(),
    ADD COLUMN browser_key text;
ALTER TABLE clients ADD COLUMN logout_callbacks text[] NOT NULL DEFAULT '{}',
    ADD COLUMN backchannel_logout_uri text;

-- Only decisions actually made by users carry over. Old client settings
-- never imply personal consent to disclosure or write access.
UPDATE grants SET approved=array_remove(approved,'groups'), decided=array_remove(decided,'groups')
 WHERE 'groups'=ANY(approved) OR 'groups'=ANY(decided);
UPDATE access_tokens SET scopes=array_remove(array_remove(array_remove(scopes,'registered'),'profile.write'),'contacts.read')
 WHERE scopes && ARRAY['registered','profile.write','contacts.read'];

CREATE TABLE app_sessions (
    sid text NOT NULL REFERENCES sessions ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
    binding uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (sid,client_id)
);
CREATE INDEX app_sessions_client ON app_sessions(client_id);
INSERT INTO app_sessions(sid,client_id) SELECT DISTINCT sid,client_id FROM access_tokens;

-- A browser preference survives changes of the ID session, including signing in
-- from another application. It contains no user profile or login credentials.
CREATE TABLE app_logout_preferences (
    browser_key text NOT NULL,
    client_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
    paused_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT (now()+interval '400 days'),
    PRIMARY KEY (browser_key, client_id)
);
CREATE INDEX app_logout_expiry ON app_logout_preferences(expires_at);

ALTER TABLE access_tokens ADD COLUMN code_digest text,
    ADD COLUMN family uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD CONSTRAINT access_family UNIQUE (family);
CREATE UNIQUE INDEX access_origin_code ON access_tokens(code_digest) WHERE code_digest IS NOT NULL;
CREATE INDEX access_session_client ON access_tokens(sid,client_id);
CREATE TABLE consumed_refresh (
    digest text PRIMARY KEY,
    family uuid NOT NULL REFERENCES access_tokens(family) ON DELETE CASCADE
);
CREATE INDEX consumed_family ON consumed_refresh(family);

-- The existing session_ended trigger already queues the legacy webhook.
-- Queue standard logout only for applications actually linked to this sid.
CREATE FUNCTION dn7_backchannel_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.expires_at > now() AND OLD.last_seen > now() -
       (CASE WHEN OLD.remembered THEN interval '7 days' ELSE interval '30 minutes' END) THEN
        INSERT INTO outbox(client_id,user_id,kind,payload)
        SELECT c.id,OLD.user_id,'oidc.logout',
               json_build_object('sid',OLD.ref,'target',c.backchannel_logout_uri)::text
        FROM app_sessions a JOIN clients c ON c.id=a.client_id
        WHERE a.sid=OLD.sid AND c.enabled AND c.backchannel_logout_uri IS NOT NULL;
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER backchannel_end BEFORE DELETE ON sessions
    FOR EACH ROW EXECUTE FUNCTION dn7_backchannel_end();
