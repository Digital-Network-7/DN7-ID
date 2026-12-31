-- Run as the migration owner on the dedicated DN7 ID database.
-- This file is embedded in the migrate command. Do not grant role membership.
-- Unscoped defaults affect functions created by the current owner in this DB.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
-- Repair existing DN7 ID installations without changing other owners' objects.
DO $acl$
DECLARE
    identity_function regprocedure;
BEGIN
    FOR identity_function IN
        SELECT p.oid::regprocedure
        FROM pg_catalog.pg_proc p
        WHERE p.pronamespace='public'::regnamespace
          AND p.proowner=current_user::regrole AND p.prokind='f'
          AND (left(p.proname,4)='dn7_' OR p.proname='close_stale_appeals')
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC',identity_function);
    END LOOP;
END
$acl$;
GRANT SELECT, INSERT ON public.managed_instance_keys TO dn7_runtime;
GRANT SELECT, DELETE ON public.delegation_receivers TO dn7_runtime;
GRANT SELECT, INSERT ON public.delegation_sources TO dn7_runtime;
GRANT UPDATE (ended_at) ON public.delegation_sources TO dn7_runtime;
GRANT SELECT, INSERT, DELETE ON public.delegation_links, public.delegations TO dn7_runtime;
GRANT UPDATE (established_at,blocked,changed_at,generation) ON public.delegation_links TO dn7_runtime;
GRANT SELECT ON public.application_clock, public.application_events, public.application_deliveries TO dn7_runtime;
GRANT UPDATE (state,due,attempt) ON public.application_deliveries TO dn7_runtime;
GRANT SELECT,INSERT ON public.application_instances TO dn7_runtime;
GRANT UPDATE (last_seen,label,revoked_at) ON public.application_instances TO dn7_runtime;
GRANT EXECUTE ON FUNCTION public.dn7_expire_application_events() TO dn7_runtime;
GRANT SELECT ON public.application_registry, public._sqlx_migrations, public.live_clients, public.audit TO dn7_runtime;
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
