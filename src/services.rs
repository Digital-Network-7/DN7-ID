//! First-party backend protocol. User OIDC and machine credentials have
//! independent eligibility, validation, token types and error handling.
use crate::*;
use axum::{
    Form,
    extract::{Path, Query, State as S},
    routing::post,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::FromRow;

mod delegations;
mod directory;
pub(crate) mod events;
mod instances;
pub(crate) mod proof;
mod source;
mod tokens;

#[derive(sqlx::FromRow)]
struct Principal {
    id: String,
    application_id: String,
    debug: bool,
    epoch: i64,
    credential_epoch: i64,
    #[sqlx(flatten)]
    credentials: clients::ClientCredentials,
}

async fn caller(s: &State, h: &HeaderMap) -> Result<Principal> {
    let (id, secret) = oidc::service_credentials(s, h).await?;
    let row=sqlx::query_as::<_,Principal>("SELECT c.id,p.id AS application_id,c.debug_parent IS NOT NULL AS debug,
      p.security_version AS epoch,c.security_version AS credential_epoch,c.secret_hash,c.previous_hash,c.previous_until FROM clients c JOIN clients p ON p.id=coalesce(c.debug_parent,c.id)
      WHERE c.id=$1 AND c.app_type='internal' AND NOT p.builtin AND c.enabled AND p.enabled
      AND (c.debug_parent IS NULL OR c.debug_until>now())")
      .bind(&id).fetch_optional(&s.pool).await?;
    let Some(principal) = row.filter(|v| v.credentials.verify(&secret)) else {
        s.rate("app-failures", ip(h), 120, 60).await?;
        return Err(Error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "应用认证失败",
        ));
    };
    s.rate("application-api", &id, 3000, 60).await?;
    Ok(principal)
}
impl Principal {
    fn production(&self) -> Result<()> {
        if self.debug || self.id != self.application_id {
            Err(denied())
        } else {
            Ok(())
        }
    }
}
fn resource(id: &str, debug: bool) -> String {
    format!("urn:dn7:app:{}:{id}", if debug { "debug" } else { "prod" })
}
fn environment(debug: bool) -> &'static str {
    if debug { "debug" } else { "production" }
}

async fn consistent(s: &State) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = s.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub fn routes() -> Router<State> {
    Router::new()
        .merge(delegations::routes())
        .route("/app/token", post(tokens::issue))
        .route("/app/token/introspect", post(tokens::introspect))
        .route("/app/instances/retire", post(instances::retire))
        .route("/admin/apps/{id}/instances", get(instances::list))
        .route("/admin/apps/instances/revoke", post(instances::revoke))
        .route("/app/applications", get(directory::all))
        .route("/app/applications/{id}", get(directory::one))
        .route("/app/applications/by-key/{key}", get(directory::by_key))
        .route("/app/origins/check", post(directory::origin))
        .route("/app/state", get(directory::state))
        .route("/app/state/snapshot", get(directory::snapshot))
        .route("/app/events", get(events::pull))
        .route("/app/events/ack", post(events::ack))
}
