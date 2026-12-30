-- Distinguish explicit termination from natural inactivity on the next client check.
CREATE TABLE revoked_sessions (
    sid text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX revoked_expiry ON revoked_sessions(expires_at);
CREATE OR REPLACE FUNCTION dn7_session_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.expires_at > now() AND OLD.last_seen > now() - (CASE WHEN OLD.remembered THEN interval '7 days' ELSE interval '30 minutes' END) THEN
    INSERT INTO revoked_sessions(sid,expires_at) VALUES(OLD.sid,OLD.expires_at) ON CONFLICT DO NOTHING;
    PERFORM dn7_event(OLD.user_id,'session.revoked',json_build_object('sid',OLD.ref)::text);
  END IF;
  RETURN OLD;
END;
$$;
