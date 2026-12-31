-- Only this fixed retention policy can remove audit rows at runtime.
CREATE FUNCTION dn7_expire_audit() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    DELETE FROM audit WHERE id IN (
        SELECT id FROM audit WHERE at < now()-interval '6 months'-interval '1 day'
        ORDER BY at LIMIT 1000
    );
END;
REVOKE ALL ON FUNCTION dn7_expire_audit() FROM PUBLIC;

-- Failed recovery checks use the existing localized, coalesced notification path.
CREATE OR REPLACE FUNCTION dn7_notice() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    lang text;
BEGIN
    IF NEW.user_id IS NULL OR NEW.action NOT IN (
        'login','login.failed','security.appeal_failed','password.changed','email.changed','account.pending','account.restored',
        'security.compromised','security.login_check','security.totp','security.removed','security.recovered',
        'security.code_used','security.codes_changed','security.passkey_added','security.passkey_removed',
        'security.passkey_enabled','security.passkey_disabled','security.passkey_renamed'
    ) THEN RETURN NEW; END IF;

    -- A guest event can provide a fallback for this notice only. Never store
    -- it on the recipient account or prefer it over a known language.
    SELECT coalesce(last_language,NEW.detail->>'language','en') INTO lang
    FROM users WHERE id=NEW.user_id AND email IS NOT NULL;
    IF NOT FOUND THEN RETURN NEW; END IF;
    -- After a successful appeal the newly verified contact receives this
    -- notice. The previous address is notified separately before unlinking.
    IF NEW.action='security.recovered' AND NEW.target IS NOT NULL THEN
        lang := coalesce((SELECT contact_language FROM appeals
            WHERE user_id=NEW.user_id AND id::text=NEW.target AND state='recovered' AND verified_contact),lang);
    END IF;
    IF NEW.action IN ('login.failed','security.login_check','security.appeal_failed') THEN
        INSERT INTO failed_login_notices(user_id,kind,retry_at) VALUES(NEW.user_id,NEW.action,now()+interval '10 minutes')
        ON CONFLICT (user_id,kind) DO UPDATE SET retry_at=EXCLUDED.retry_at
        WHERE failed_login_notices.retry_at<=now();
        IF NOT FOUND THEN RETURN NEW; END IF;
    END IF;
    INSERT INTO outbox(kind,user_id,payload,language) VALUES('notice',NEW.user_id,NEW.action,lang);
    RETURN NEW;
END;
$$;
