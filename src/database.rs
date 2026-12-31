//! Only the one-shot migration process receives the schema owner's connection.
use crate::{PgPool, PgPoolOptions, config};
use anyhow::{Result, ensure};
static SCHEMA: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

// 0021 is immutable in released databases. Check old installations before
// handing the connection to SQLx, including the local auto-migration path.
async fn upgrade(pool: &PgPool) -> Result<()> {
    let legacy: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.clients') IS NOT NULL AND
         NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.clients')
                    AND attname='debug_parent' AND NOT attisdropped)",
    )
    .fetch_one(pool)
    .await?;
    if legacy
        && std::env::var("DN7_CONFIRM_INTERNAL_ADMISSION").as_deref() != Ok("application-enforced")
    {
        let restricted: bool = sqlx::query_scalar(include_str!("../deploy/check_admission.sql"))
            .fetch_one(pool)
            .await?;
        ensure!(
            !restricted,
            "migration 0021 would open restricted internal applications. Check application-side access controls, then set DN7_CONFIRM_INTERNAL_ADMISSION=application-enforced for this migration only"
        );
    }
    // Use one pinned owner connection. Only the new migration consumes this
    // deployment-specific allowlist. No host names or secrets are compiled in.
    let mut connection = pool.acquire().await?;
    let application_keys = std::env::var("DN7_APPLICATION_KEYS").unwrap_or_else(|_| "{}".into());
    sqlx::query("SELECT set_config('dn7.application_keys',$1,false)")
        .bind(application_keys)
        .execute(&mut *connection)
        .await?;
    SCHEMA.run(&mut *connection).await?;
    Ok(())
}

pub async fn migrate() -> Result<()> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&config::secret_env("DATABASE_URL")?)
        .await?;
    let role = std::env::var("DN7_RUNTIME_ROLE").unwrap_or_default();
    ensure!(
        role.is_empty() || role == "dn7_runtime",
        "invalid runtime role"
    );
    if !role.is_empty() {
        ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_roles WHERE rolname='dn7_runtime' AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls))").fetch_one(&pool).await?,"create the limited dn7_runtime role first");
    }
    upgrade(&pool).await?;
    if !role.is_empty() {
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(include_str!("../deploy/runtime.sql"))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    pool.close().await;
    Ok(())
}
pub(super) async fn prepare(pool: &PgPool, local: bool) -> Result<()> {
    if local {
        upgrade(pool).await?;
        return Ok(());
    }
    let limited = sqlx::query_scalar::<_, bool>(
        "SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls)
        AND NOT has_schema_privilege('public','CREATE')
        AND NOT has_table_privilege('public.audit','UPDATE,DELETE,TRUNCATE')
        AND NOT has_table_privilege('public._sqlx_migrations','INSERT,UPDATE,DELETE,TRUNCATE')
        AND NOT EXISTS(SELECT FROM pg_class c WHERE c.relnamespace='public'::regnamespace
            AND c.relkind IN ('r','p') AND pg_has_role(c.relowner,'MEMBER'))
        AND has_column_privilege('public.audit','action','INSERT')
        AND has_function_privilege('public.dn7_expire_audit()','EXECUTE')
        FROM pg_roles WHERE rolname=current_user",
    )
    .fetch_one(pool)
    .await?;
    ensure!(
        limited,
        "serve requires a separate limited database role; run migrate with the owner first"
    );
    let rows = sqlx::query_as::<_, (i64, bool, Vec<u8>)>(
        "SELECT version,success,checksum FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await?;
    ensure!(
        rows.len() == SCHEMA.iter().count()
            && rows.iter().zip(SCHEMA.iter()).all(|((v, ok, sum), m)| *ok
                && *v == m.version
                && sum.as_slice() == m.checksum.as_ref()),
        "database migrations do not match this release"
    );
    Ok(())
}
