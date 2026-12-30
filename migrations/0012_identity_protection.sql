-- All device tags are keyed, first-party, and independent of authentication.
ALTER TABLE platform ADD COLUMN risk jsonb NOT NULL DEFAULT '{}';
CREATE TABLE registration_hits (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device text NOT NULL, cohort text NOT NULL,
    at timestamptz NOT NULL DEFAULT now(), exception boolean NOT NULL DEFAULT false
);
CREATE INDEX registration_by_device ON registration_hits(device,at DESC);
CREATE INDEX registration_by_cohort ON registration_hits(cohort,at DESC);
CREATE INDEX registration_expiry ON registration_hits(at);
CREATE TABLE risk_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    action text NOT NULL, device text NOT NULL, platform text NOT NULL,
    reason text NOT NULL, result text NOT NULL, at timestamptz NOT NULL DEFAULT now(),
    until_at timestamptz, released_at timestamptz, released_by bigint REFERENCES users
);
CREATE INDEX risk_recent ON risk_events(at DESC,id DESC);
CREATE INDEX risk_device ON risk_events(device,at DESC);
CREATE TABLE risk_exceptions (
    device text PRIMARY KEY,expires_at timestamptz NOT NULL,
    event_id uuid NOT NULL UNIQUE REFERENCES risk_events ON DELETE CASCADE
);
CREATE TABLE recovery_codes (
    user_id bigint NOT NULL REFERENCES users, digest text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(user_id,digest)
);
CREATE TABLE account_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint NOT NULL REFERENCES users,
    kind text NOT NULL CHECK(kind IN ('username','email','password','device','network')),
    value text NOT NULL, at timestamptz NOT NULL DEFAULT now(), UNIQUE(user_id,kind,value)
);
CREATE INDEX account_history_lookup ON account_history(user_id,kind,at DESC,id DESC);
CREATE INDEX account_history_expiry ON account_history(at);
ALTER TABLE appeals
    ADD COLUMN user_id bigint REFERENCES users,
    ADD COLUMN revision bigint,
    ADD COLUMN verified_contact boolean NOT NULL DEFAULT false,
    ADD COLUMN score smallint NOT NULL DEFAULT 0,
    ADD COLUMN possible smallint NOT NULL DEFAULT 0,
    ADD COLUMN evidence jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN proof text,
    ADD COLUMN supplement text,
    ADD COLUMN due timestamptz,
    ADD COLUMN approved_at timestamptz,
    ADD COLUMN disputed_at timestamptz,
    ADD COLUMN last_sent timestamptz,
    ADD COLUMN link_tag text;
-- Pre-upgrade requests never had a verified contact or an account binding.
-- Keep them available for examination without guessing an owner.
CREATE INDEX appeals_for_account ON appeals(user_id,created_at DESC);
CREATE INDEX appeals_due ON appeals(due) WHERE due IS NOT NULL;
CREATE INDEX appeals_expiry ON appeals(handled_at) WHERE handled_at IS NOT NULL;
CREATE INDEX appeals_contact ON appeals(lower(login),lower(contact),created_at DESC);
CREATE UNIQUE INDEX appeals_one_release ON appeals(user_id) WHERE state IN ('waiting','ready');
CREATE INDEX app_history ON audit(user_id,target) WHERE action='authorization';

CREATE INDEX risk_by_result ON risk_events(result,at DESC,id DESC);
CREATE INDEX risk_exception_expiry ON risk_exceptions(expires_at);
CREATE INDEX appeals_by_stage ON appeals(state,created_at DESC) WHERE handled_at IS NULL;
CREATE INDEX appeals_by_contact ON appeals(user_id,lower(contact),created_at DESC) WHERE verified_contact;
CREATE INDEX history_by_device_expiry ON account_history(at) WHERE kind IN ('network','device');
ALTER TABLE appeals ADD CONSTRAINT score_range CHECK(score BETWEEN 0 AND possible AND possible BETWEEN 0 AND 100);
ALTER TABLE appeals ADD CONSTRAINT release_requires_proof CHECK(
    state NOT IN ('waiting','ready') OR
    (verified_contact AND user_id IS NOT NULL AND revision IS NOT NULL AND proof IS NOT NULL AND
     possible>0 AND score*100>=possible*60 AND approved_at IS NOT NULL AND due IS NOT NULL)
);

-- A credential/version change or emergency sign-out invalidates pending evidence.
-- Apply the same rule during disaster recovery, even outside the HTTP service.
CREATE FUNCTION close_stale_appeals() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE appeals SET state='closed',handled_at=now(),due=NULL,link_tag=NULL
     WHERE user_id=NEW.id AND handled_at IS NULL AND verified_contact
       AND (revision IS DISTINCT FROM NEW.auth_version OR NEW.owner);
    RETURN NEW;
END $$;
CREATE TRIGGER user_changed_during_appeal AFTER UPDATE OF auth_version,owner ON users
FOR EACH ROW WHEN (NEW.auth_version IS DISTINCT FROM OLD.auth_version OR NEW.owner IS DISTINCT FROM OLD.owner)
EXECUTE FUNCTION close_stale_appeals();
