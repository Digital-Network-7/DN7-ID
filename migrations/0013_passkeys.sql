-- No legacy credential is convertible. Lock out a concurrent legacy writer
-- before checking the preconditions. SQLx runs this migration in a transaction.
LOCK TABLE users, security_keys IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM security_keys) THEN
        RAISE EXCEPTION 'security_keys is not empty; stop upgrade and retain all existing credentials';
    END IF;
    IF (EXISTS (SELECT FROM users) OR EXISTS (SELECT FROM platform WHERE registrations > 0))
       AND NOT EXISTS (SELECT FROM users WHERE owner AND removed_at IS NULL
                       AND deleting_at IS NULL AND nullif(totp, '') IS NOT NULL) THEN
        RAISE EXCEPTION 'the current owner needs totp before the passkey upgrade';
    END IF;
END $$;
DROP TABLE security_keys;

-- A challenge starts before the account is known. The generation lets the
-- server reject assertions started before a subsequent security change.
CREATE SEQUENCE passkey_generation;
ALTER TABLE users ADD COLUMN passkey_generation bigint NOT NULL DEFAULT 0;
CREATE TABLE passkeys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id bigint NOT NULL REFERENCES users,
    credential text NOT NULL UNIQUE,
    data jsonb NOT NULL,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 48),
    skip_second boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    UNIQUE (user_id,id)
);
-- Cascading through sessions preserves the existing app revocation triggers.
ALTER TABLE sessions
    ADD COLUMN passkey_id uuid,
    ADD COLUMN passkey_skipped boolean NOT NULL DEFAULT false,
    ADD CHECK (NOT passkey_skipped OR passkey_id IS NOT NULL),
    ADD FOREIGN KEY (user_id,passkey_id) REFERENCES passkeys(user_id,id) ON DELETE CASCADE;
CREATE INDEX sessions_passkey ON sessions(passkey_id) WHERE passkey_id IS NOT NULL;

CREATE FUNCTION dn7_passkey_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.passkey_generation := nextval('passkey_generation');
    IF OLD.owner IS DISTINCT FROM NEW.owner OR OLD.totp IS DISTINCT FROM NEW.totp
       OR OLD.password_hash IS DISTINCT FROM NEW.password_hash THEN
        UPDATE passkeys SET skip_second=false WHERE user_id=OLD.id AND skip_second;
        IF FOUND THEN
            DELETE FROM sessions WHERE user_id=OLD.id AND passkey_skipped;
            INSERT INTO audit(user_id,action) VALUES(OLD.id,'security.passkey_disabled');
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER passkey_policy BEFORE UPDATE OF auth_version,owner,totp,password_hash ON users
FOR EACH ROW EXECUTE FUNCTION dn7_passkey_policy();
