-- NULL means “follow this device”. The last authenticated language is only
-- a fallback for mail and is never returned as a device preference.
ALTER TABLE users
    ADD COLUMN language text CHECK (language IN ('zh-CN','zh-TW','en','ja','ko','fr','de','es','pt','ru')),
    ADD COLUMN timezone text,
    ADD COLUMN last_language text CHECK (last_language IN ('zh-CN','zh-TW','en','ja','ko','fr','de','es','pt','ru'));
ALTER TABLE appeals ADD COLUMN contact_language text NOT NULL DEFAULT 'en';
-- Existing notices were always in Simplified Chinese. Leave their payloads
-- untouched and distinguish them by a NULL language at delivery.
ALTER TABLE outbox ADD COLUMN language text;

CREATE OR REPLACE FUNCTION dn7_notice() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    lang text;
BEGIN
    IF NEW.user_id IS NULL OR NEW.action NOT IN (
        'login','login.failed','password.changed','email.changed','account.pending','account.restored',
        'security.compromised','security.login_check','security.totp','security.removed','security.recovered',
        'security.code_used','security.codes_changed','security.passkey_added','security.passkey_removed',
        'security.passkey_enabled','security.passkey_disabled','security.passkey_renamed'
    ) THEN RETURN NEW; END IF;

    -- A guest event can provide a fallback for this notice only. Never store
    -- it on the recipient account or prefer it over a known language.
    SELECT coalesce(language,last_language,NEW.detail->>'language','en') INTO lang
    FROM users WHERE id=NEW.user_id AND email IS NOT NULL;
    IF NOT FOUND THEN RETURN NEW; END IF;
    -- After a successful appeal the newly verified contact receives this
    -- notice. The previous address is notified separately before unlinking.
    IF NEW.action='security.recovered' AND NEW.target IS NOT NULL THEN
        lang := coalesce((SELECT contact_language FROM appeals
            WHERE user_id=NEW.user_id AND id::text=NEW.target AND state='recovered' AND verified_contact),lang);
    END IF;
    IF NEW.action IN ('login.failed','security.login_check') THEN
        INSERT INTO failed_login_notices(user_id,kind,retry_at) VALUES(NEW.user_id,NEW.action,now()+interval '10 minutes')
        ON CONFLICT (user_id,kind) DO UPDATE SET retry_at=EXCLUDED.retry_at
        WHERE failed_login_notices.retry_at<=now();
        IF NOT FOUND THEN RETURN NEW; END IF;
    END IF;
    INSERT INTO outbox(kind,user_id,payload,language) VALUES('notice',NEW.user_id,NEW.action,lang);
    RETURN NEW;
END;
$$;
