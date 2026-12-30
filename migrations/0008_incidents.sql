-- Keep separate notification windows for incorrect passwords and unusual sign-ins.
ALTER TABLE failed_login_notices ADD COLUMN kind text NOT NULL DEFAULT 'login.failed';
ALTER TABLE failed_login_notices DROP CONSTRAINT failed_login_notices_pkey;
ALTER TABLE failed_login_notices ADD PRIMARY KEY(user_id,kind);
CREATE OR REPLACE FUNCTION dn7_notice() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
   IF NEW.user_id IS NULL OR NEW.action NOT IN ('login','login.failed','password.changed','email.changed',
      'security.compromised','security.login_check','security.totp','security.added','security.removed','account.pending','account.restored','security.recovered')
      OR NOT EXISTS (SELECT 1 FROM users WHERE id=NEW.user_id AND email IS NOT NULL) THEN
       RETURN NEW;
   END IF;
   IF NEW.action IN ('login.failed','security.login_check') THEN
       INSERT INTO failed_login_notices(user_id,kind,retry_at) VALUES(NEW.user_id,NEW.action,now()+interval '10 minutes')
       ON CONFLICT (user_id,kind) DO UPDATE SET retry_at=EXCLUDED.retry_at
       WHERE failed_login_notices.retry_at<=now();
       IF NOT FOUND THEN RETURN NEW; END IF;
   END IF;
   INSERT INTO outbox(kind,user_id,payload) VALUES('notice',NEW.user_id,NEW.action);
   RETURN NEW;
END;
$$;
CREATE INDEX outbox_recent ON outbox(created_at DESC, id DESC);
CREATE INDEX outbox_pending_client ON outbox(client_id,created_at,id) WHERE state IN ('waiting','failed');
CREATE INDEX outbox_waiting_expiry ON outbox(created_at) WHERE state='waiting' AND kind<>'account.removed';
CREATE INDEX outbox_claim_recovery ON outbox(due) WHERE state='sending';
