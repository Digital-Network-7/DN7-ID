-- Independent of idle time, single sign-on auth_time and administrator checks.
-- Existing sessions deliberately start without a reusable verification.
ALTER TABLE sessions
    ADD COLUMN verified_at timestamptz,
    ADD COLUMN strong_at timestamptz,
    ADD COLUMN proof_context text,
    ADD COLUMN proof_epoch bigint NOT NULL DEFAULT 0,
    ADD COLUMN proof_restricted boolean NOT NULL DEFAULT false;
