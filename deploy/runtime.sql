-- Run as the migration owner on the dedicated DN7 ID database.
-- This file is embedded in the migrate command. Do not grant role membership.
GRANT SELECT ON public._sqlx_migrations, public.live_clients, public.audit TO dn7_runtime;
GRANT INSERT(user_id,action,target,ip,detail) ON public.audit TO dn7_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON
    public.users, public.names, public.sessions, public.appeals, public.roles,
    public.memberships, public.clients, public.client_roles, public.grants,
    public.access_tokens, public.outbox, public.avatars, public.revoked_sessions,
    public.failed_login_notices, public.app_sessions, public.app_logout_preferences,
    public.consumed_refresh, public.pairwise_subjects, public.registration_hits,
    public.risk_events, public.risk_exceptions, public.recovery_codes,
    public.account_history, public.passkeys TO dn7_runtime;
GRANT SELECT,UPDATE ON public.platform TO dn7_runtime;
GRANT USAGE ON SEQUENCE public.passkey_generation TO dn7_runtime;
GRANT EXECUTE ON FUNCTION public.dn7_expire_audit(),
    public.dn7_operator(bigint), public.dn7_protected(bigint),
    public.dn7_event(bigint,text,text,text), public.dn7_effective_groups(bigint),
    public.dn7_admission_counts(text,bigint), public.dn7_group_delta(bigint,uuid[],uuid[])
    TO dn7_runtime;
