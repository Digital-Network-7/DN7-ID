-- HTTP acceptance does not confirm that the relying party processed a removal.
ALTER TABLE outbox ADD COLUMN cleanup_result text CHECK (
    cleanup_result IS NULL OR (kind='account.removed' AND cleanup_result IN
    ('deleted','anonymized','no_data','retained_by_law','failed'))
);
CREATE INDEX outbox_created ON outbox(created_at DESC);
CREATE INDEX outbox_pending_receipts ON outbox(client_id,created_at) WHERE state IN ('waiting','failed');
CREATE INDEX audit_login_checks ON audit(user_id,action,at DESC) WHERE action IN ('login','login.failed');
CREATE INDEX account_cleanup_audit ON audit(target,at DESC) WHERE action='account.cleanup_report';
