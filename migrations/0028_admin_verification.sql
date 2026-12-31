-- Only a new password and authenticator check can open this session window.
ALTER TABLE sessions ADD COLUMN admin_until timestamptz, ADD COLUMN admin_context text;

-- Older releases let active administrators opt back into passkey exemptions.
-- Keep the credentials and ordinary users' choices. Session deletion follows
-- the normal revocation and back-channel logout triggers.
WITH disabled AS (
    UPDATE passkeys SET skip_second=false
    WHERE skip_second AND dn7_protected(user_id)
    RETURNING user_id
)
INSERT INTO audit(user_id,action)
SELECT DISTINCT user_id,'security.passkey_disabled' FROM disabled;

DELETE FROM sessions WHERE passkey_skipped AND dn7_protected(user_id);
