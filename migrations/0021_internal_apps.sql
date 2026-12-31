-- Each registration owns at most one independent debug identity. Keep the
-- original client IDs, credentials, grants and enabled flags during upgrade.
ALTER TABLE clients
    ADD COLUMN debug_parent text UNIQUE REFERENCES clients(id) ON DELETE CASCADE,
    ADD COLUMN debug_until timestamptz,
    ADD COLUMN debug_secret text,
    ADD CONSTRAINT debug_settings CHECK (
        (debug_parent IS NULL AND debug_until IS NULL AND debug_secret IS NULL)
        OR (debug_parent IS NOT NULL AND debug_parent <> id AND app_type='internal'
            AND debug_until IS NOT NULL AND debug_secret IS NOT NULL
            AND cardinality(logout_callbacks)=0 AND backchannel_logout_uri IS NULL
            AND webhook IS NULL AND hook_key IS NULL AND previous_hash IS NULL)
    );

-- Old deployments may have reused a name across environments. Prefer keeping
-- the production name and use a deterministic suffix on collisions only.
DO $$
DECLARE
    duplicate record;
    suffix text;
    i integer;
BEGIN
    FOR duplicate IN
        SELECT * FROM (
            SELECT id,product,name,environment,row_number() OVER (
                PARTITION BY product,name ORDER BY (environment='production') DESC,created_at,id
            ) AS ordinal FROM clients
        ) AS ranked WHERE ordinal>1 ORDER BY id
    LOOP
        i:=1;
        LOOP
            suffix:=' (' || duplicate.environment || CASE WHEN i=1 THEN '' ELSE ' '||i::text END || ')';
            EXIT WHEN NOT EXISTS(SELECT FROM clients WHERE product=duplicate.product AND
                name=left(duplicate.name,64-length(suffix))||suffix);
            i:=i+1;
        END LOOP;
        UPDATE clients SET name=left(duplicate.name,64-length(suffix))||suffix WHERE id=duplicate.id;
    END LOOP;
END;
$$;
ALTER TABLE clients DROP COLUMN environment;
CREATE UNIQUE INDEX official_app_name ON clients(product,name) WHERE debug_parent IS NULL;

DELETE FROM client_roles cr USING clients c WHERE c.id=cr.client_id AND c.app_type='internal';
UPDATE clients SET policy='open',version=version+1 WHERE app_type='internal' AND policy<>'open';
ALTER TABLE clients ADD CONSTRAINT internal_admission CHECK (app_type<>'internal' OR policy='open');

CREATE VIEW live_clients AS
    SELECT c.* FROM clients c WHERE c.enabled AND (c.debug_parent IS NULL OR (
        c.debug_until>now() AND EXISTS (
            SELECT FROM clients p WHERE p.id=c.debug_parent AND p.enabled
                AND p.app_type='internal' AND p.debug_parent IS NULL
        )
    ));

-- Pending codes carry a client version and app-session binding. Never revive
-- the old binding by toggling the parent back on.
CREATE FUNCTION dn7_debug_parent_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE child text;
BEGIN
    UPDATE clients SET name=NEW.name,product=NEW.product,icon=NEW.icon,accent=NEW.accent,
        description=NEW.description,version=version+1
        WHERE debug_parent=NEW.id RETURNING id INTO child;
    IF child IS NOT NULL AND NOT NEW.enabled THEN
        DELETE FROM access_tokens WHERE client_id=child;
        DELETE FROM app_sessions WHERE client_id=child;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER debug_parent_changed AFTER UPDATE OF name,product,icon,accent,description,enabled ON clients
    FOR EACH ROW WHEN (NEW.debug_parent IS NULL AND
      (NEW.enabled,NEW.name,NEW.product,NEW.icon,NEW.accent,NEW.description) IS DISTINCT FROM
      (OLD.enabled,OLD.name,OLD.product,OLD.icon,OLD.accent,OLD.description))
    EXECUTE FUNCTION dn7_debug_parent_changed();

-- A debug login can read current claims but is never an event destination.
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
            'product',c.product,'subject',p.subject)::text,'waiting'
        FROM grants g JOIN clients c ON c.id=g.client_id
        JOIN pairwise_subjects p ON p.user_id=g.user_id AND p.sector=c.sector
        WHERE g.user_id=who AND c.app_type='authorized'
          AND (affected IS NULL OR g.client_id=affected);
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_group_delta(who bigint, added uuid[], lost uuid[])
RETURNS void LANGUAGE sql AS $$
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT c.id,who,'groups.changed','{}',CASE WHEN c.webhook IS NULL THEN 'waiting' ELSE 'queued' END
    FROM grants g JOIN clients c ON c.id=g.client_id
    WHERE g.user_id=who AND g.revoked_at IS NULL AND c.enabled
        AND c.debug_parent IS NULL AND c.app_type='internal';
$$;

-- Automatic membership changes when ownership passes to/from a manual
-- administrator. Notify each user once even when their role list is identical.
CREATE OR REPLACE FUNCTION dn7_membership_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    delta record;
BEGIN
    IF TG_OP='INSERT' THEN
        FOR delta IN SELECT user_id, array_agg(role_id) AS ids FROM new_rows
                     WHERE active_on_write GROUP BY user_id LOOP
            PERFORM dn7_group_delta(delta.user_id,delta.ids,'{}');
        END LOOP;
    ELSIF TG_OP='DELETE' THEN
        FOR delta IN SELECT user_id, array_agg(role_id) AS ids FROM old_rows
                     WHERE active_on_write GROUP BY user_id LOOP
            PERFORM dn7_group_delta(delta.user_id,'{}',delta.ids);
        END LOOP;
    ELSE
        FOR delta IN
            WITH changed AS (
                SELECT user_id,role_id,coalesce(n.active_on_write,false) AS joined
                FROM old_rows o FULL JOIN new_rows n USING(user_id,role_id)
                WHERE coalesce(o.active_on_write,false) <> coalesce(n.active_on_write,false)
                   OR (n.active_on_write AND o.expires_at<=now())
                   OR o.automatic IS DISTINCT FROM n.automatic
            )
            SELECT user_id,
                coalesce(array_agg(role_id) FILTER (WHERE joined),'{}') AS added,
                coalesce(array_agg(role_id) FILTER (WHERE NOT joined),'{}') AS lost
            FROM changed GROUP BY user_id
        LOOP
            PERFORM dn7_group_delta(delta.user_id,delta.added,delta.lost);
        END LOOP;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION dn7_group_renamed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT g.client_id,m.user_id,'groups.changed','{}',
           CASE WHEN c.webhook IS NULL THEN 'waiting' ELSE 'queued' END
    FROM memberships m
    JOIN grants g ON g.user_id=m.user_id AND g.revoked_at IS NULL
    JOIN clients c ON c.id=g.client_id AND c.app_type='internal' AND c.enabled AND c.debug_parent IS NULL
    WHERE m.role_id=NEW.id AND (m.expires_at IS NULL OR m.expires_at>now());
    RETURN NULL;
END;
$$;
