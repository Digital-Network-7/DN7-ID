-- User-visible changes and their notifications commit or roll back together.
CREATE FUNCTION dn7_event(who bigint, topic text, details text DEFAULT '{}', affected text DEFAULT NULL)
RETURNS void LANGUAGE sql AS $$
    INSERT INTO outbox(client_id,user_id,kind,payload,state)
    SELECT g.client_id,who,topic,details,CASE WHEN c.enabled AND c.webhook IS NOT NULL THEN 'queued' ELSE 'waiting' END
    FROM grants g JOIN clients c ON g.client_id=c.id
    WHERE g.user_id=who AND (affected IS NULL OR g.client_id=affected);
$$;

CREATE FUNCTION dn7_session_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.expires_at > now() AND OLD.last_seen > now() - (CASE WHEN OLD.remembered THEN interval '7 days' ELSE interval '30 minutes' END) THEN
    PERFORM dn7_event(OLD.user_id,'session.revoked',json_build_object('sid',OLD.ref)::text);
  END IF;
  RETURN OLD;
END;
$$;
CREATE TRIGGER session_ended BEFORE DELETE ON sessions FOR EACH ROW EXECUTE FUNCTION dn7_session_end();

CREATE FUNCTION dn7_user_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.removed_at IS NOT NULL THEN RETURN NEW; END IF;
  IF NEW.banned_until IS DISTINCT FROM OLD.banned_until OR NEW.deleting_at IS DISTINCT FROM OLD.deleting_at THEN
    PERFORM dn7_event(NEW.id,'access.changed');
  END IF;
  IF NEW.username IS DISTINCT FROM OLD.username OR NEW.nickname IS DISTINCT FROM OLD.nickname OR NEW.avatar IS DISTINCT FROM OLD.avatar OR NEW.email IS DISTINCT FROM OLD.email THEN
    PERFORM dn7_event(NEW.id,'profile.updated');
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER user_changed AFTER UPDATE OF nickname,avatar,username,email,banned_until,deleting_at ON users FOR EACH ROW EXECUTE FUNCTION dn7_user_change();

CREATE FUNCTION dn7_membership_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  uid bigint := COALESCE(NEW.user_id,OLD.user_id);
  gid uuid := COALESCE(NEW.role_id,OLD.role_id);
BEGIN
  PERFORM dn7_event(uid,'access.changed','{}',client_id) FROM client_roles WHERE role_id=gid;
  RETURN NULL;
END;
$$;
CREATE TRIGGER group_change AFTER INSERT OR UPDATE OR DELETE ON memberships FOR EACH ROW EXECUTE FUNCTION dn7_membership_change();

CREATE FUNCTION dn7_authorization_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.approved IS DISTINCT FROM NEW.approved THEN
       PERFORM dn7_event(NEW.user_id,'grant.changed','{}',NEW.client_id);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER authorization_change AFTER UPDATE OF approved ON grants FOR EACH ROW EXECUTE FUNCTION dn7_authorization_change();

CREATE FUNCTION dn7_notice() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
   IF NEW.user_id IS NOT NULL AND NEW.action IN ('login','login.failed','password.changed','email.changed','security.totp','security.added','security.removed','account.pending','account.restored','security.recovered') THEN
      INSERT INTO outbox(kind,user_id,payload) SELECT 'notice', NEW.user_id, NEW.action FROM users WHERE id=NEW.user_id AND email IS NOT NULL;
   END IF;
   RETURN NEW;
END;
$$;
CREATE TRIGGER security_notice AFTER INSERT ON audit FOR EACH ROW EXECUTE FUNCTION dn7_notice();

CREATE INDEX outbox_poll ON outbox(client_id,created_at) WHERE state='waiting';
CREATE INDEX outbox_users ON outbox(user_id);
CREATE INDEX prefix_names ON users(lower(username) text_pattern_ops);
CREATE INDEX users_pending_session ON sessions(last_seen);
CREATE INDEX pending_appeals ON appeals(state,created_at);
