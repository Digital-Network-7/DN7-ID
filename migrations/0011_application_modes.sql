-- The pre-upgrade population already uses the root issuer and numeric sub.
-- Install that value for existing rows, and use the restricted type for new apps.
ALTER TABLE clients
    ADD COLUMN app_type text NOT NULL DEFAULT 'internal'
        CHECK (app_type IN ('internal','authorized')),
    ADD COLUMN sector text,
    ADD COLUMN sector_identifier_uri text,
    ADD COLUMN required_scopes text[] NOT NULL DEFAULT '{}';
ALTER TABLE clients ALTER COLUMN app_type SET DEFAULT 'authorized',
    ADD CONSTRAINT client_mode_settings CHECK (
        (app_type='internal' AND sector IS NULL AND sector_identifier_uri IS NULL
         AND cardinality(required_scopes)=0)
        OR
        (app_type='authorized' AND sector IS NOT NULL AND length(sector)>0
         AND required_scopes <@ ARRAY['profile','email','registered']::text[]
         AND cardinality(logout_callbacks)=0 AND backchannel_logout_uri IS NULL
         AND webhook IS NULL AND hook_key IS NULL)
    );
CREATE FUNCTION dn7_app_identity_fixed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.app_type IS DISTINCT FROM OLD.app_type OR NEW.sector IS DISTINCT FROM OLD.sector THEN
        RAISE EXCEPTION 'An existing issuer and subject sector are immutable'
            USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER app_identity_fixed BEFORE UPDATE OF app_type,sector ON clients
    FOR EACH ROW EXECUTE FUNCTION dn7_app_identity_fixed();

-- Mappings are independent of permission decisions. Re-consent must never
-- create a new relying-party account for the same person and sector.
CREATE TABLE pairwise_subjects (
    user_id bigint NOT NULL REFERENCES users,
    sector text NOT NULL,
    subject uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    PRIMARY KEY (user_id,sector)
);
ALTER TABLE grants ADD COLUMN revoked_at timestamptz,
    ADD COLUMN revision bigint NOT NULL DEFAULT 1;
CREATE INDEX current_grants_by_owner ON grants(user_id,changed_at DESC,client_id)
    WHERE revoked_at IS NULL;

-- An ID event includes an internal numeric identifier. Never send one to a
-- consent-based client. For deleted accounts, retain only a private task for
-- the operator with the identifier the site can recognize. No delivery job
-- can claim it. A later deletion of the client cannot erase that task.
CREATE OR REPLACE FUNCTION dn7_event(who bigint, topic text, details text DEFAULT '{}', affected text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT g.client_id,who,topic,details,CASE WHEN c.enabled AND c.webhook IS NOT NULL THEN 'queued' ELSE 'waiting' END
    FROM grants g JOIN clients c ON g.client_id=c.id
    WHERE g.user_id=who AND c.app_type='internal' AND g.revoked_at IS NULL
      AND (affected IS NULL OR g.client_id=affected);
    IF topic='account.removed' THEN
        INSERT INTO outbox(user_id,kind,payload,state)
        SELECT who,topic,json_build_object('manual',true,'client_id',c.id,'name',c.name,
            'product',c.product,'subject',p.subject)::text,'waiting'
        FROM grants g JOIN clients c ON c.id=g.client_id
        JOIN pairwise_subjects p ON p.user_id=g.user_id AND p.sector=c.sector
        WHERE g.user_id=who AND c.app_type='authorized'
          AND (affected IS NULL OR g.client_id=affected);
    END IF;
END;
$$;
CREATE INDEX manual_cleanup_pending ON outbox(created_at,id)
    WHERE kind='account.removed' AND client_id IS NULL AND state IN ('waiting','failed');
