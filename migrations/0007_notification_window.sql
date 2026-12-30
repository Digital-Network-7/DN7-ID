-- Alert once per account per 10-minute window while preserving all audit events.
CREATE TABLE failed_login_notices (
    user_id bigint PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    retry_at timestamptz NOT NULL
);
CREATE INDEX failed_login_retry ON failed_login_notices(retry_at);
CREATE OR REPLACE FUNCTION dn7_notice() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
   IF NEW.user_id IS NULL OR NEW.action NOT IN ('login','login.failed','password.changed','email.changed',
      'security.totp','security.added','security.removed','account.pending','account.restored','security.recovered')
      OR NOT EXISTS (SELECT 1 FROM users WHERE id=NEW.user_id AND email IS NOT NULL) THEN
       RETURN NEW;
   END IF;
   IF NEW.action='login.failed' THEN
       INSERT INTO failed_login_notices(user_id,retry_at) VALUES(NEW.user_id,now()+interval '10 minutes')
       ON CONFLICT (user_id) DO UPDATE SET retry_at=EXCLUDED.retry_at
       WHERE failed_login_notices.retry_at<=now();
       IF NOT FOUND THEN RETURN NEW; END IF;
   END IF;
   INSERT INTO outbox(kind,user_id,payload) VALUES('notice',NEW.user_id,NEW.action);
   RETURN NEW;
END;
$$;
CREATE INDEX ban_history ON audit(target,at DESC,id DESC) WHERE action IN ('admin.user.ban','admin.user.unban');
CREATE INDEX membership_pages ON memberships(role_id,granted_at DESC,user_id);
CREATE INDEX grant_pages ON grants(user_id,changed_at DESC,client_id);
