//! Recovery codes are single-use second factors, never login or reset tokens.
use crate::*;
use axum::extract::State as S;

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

fn digest(s: &State, id: i64, input: &str) -> String {
    let code: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    risk::tag(s, "backup-code", &format!("{id}:{code}"))
}
pub(crate) async fn replace(s: &State, tx: &mut Tx<'_>, id: i64) -> Result<Vec<String>> {
    let mut result = Vec::with_capacity(10);
    let mut values = Vec::with_capacity(10);
    for _ in 0..10 {
        let raw = hex::encode_upper(crypto::random::<16>());
        let code = (0..4)
            .map(|i| &raw[i * 8..i * 8 + 8])
            .collect::<Vec<_>>()
            .join("-");
        values.push(digest(s, id, &code));
        result.push(code);
    }
    sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO recovery_codes(user_id,digest) SELECT $1,unnest($2::text[])")
        .bind(id)
        .bind(values)
        .execute(&mut **tx)
        .await?;
    Ok(result)
}
pub(crate) async fn on_enrol(
    s: &State,
    tx: &mut Tx<'_>,
    me: &session::Viewer,
) -> Result<Json<Value>> {
    if me.totp_enabled || me.keys > 0 {
        return Ok(ok());
    }
    let list = replace(s, tx, me.id).await?;
    Ok(Json(json!({"ok":true,"codes":list})))
}
pub(crate) async fn consume(
    s: &State,
    id: i64,
    version: i64,
    code: &str,
    addr: &str,
) -> Result<bool> {
    if code.is_empty() || code.len() > 72 {
        return Ok(false);
    }
    s.rate("code-consume", &id.to_string(), 8, 900).await?;
    let mut tx = s.pool.begin().await?;
    let found = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM users WHERE id=$1 AND auth_version=$2 AND removed_at IS NULL
       AND deleting_at IS NULL AND (banned_until IS NULL OR banned_until<=now())
       AND (totp IS NOT NULL OR EXISTS(SELECT FROM security_keys WHERE user_id=$1)) FOR UPDATE",
    )
    .bind(id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await?;
    if found.is_none() {
        return Ok(false);
    }
    let deleted = sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1 AND digest=$2")
        .bind(id)
        .bind(digest(s, id, code))
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Ok(false);
    }
    record(&mut tx, id, addr, "security.code_used").await?;
    tx.commit().await?;
    Ok(true)
}
async fn record(tx: &mut Tx<'_>, id: i64, addr: &str, action: &str) -> Result<()> {
    sqlx::query("INSERT INTO audit(user_id,action,ip) VALUES($1,$2,$3)")
        .bind(id)
        .bind(action)
        .bind(addr)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO outbox(kind,user_id,payload) SELECT 'notice',id,$2 FROM users WHERE id=$1 AND email IS NOT NULL")
        .bind(id).bind(action).execute(&mut **tx).await?;
    Ok(())
}
async fn status(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id=$1")
        .bind(me.id)
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(
        json!({"remaining":left,"enabled":me.keys>0||me.totp_enabled}),
    ))
}
async fn generate(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    if !me.totp_enabled && me.keys == 0 {
        return Err(bad("请先开启验证器或添加安全密钥"));
    }
    account::fresh(&s, &h, &me, &v).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 AND auth_version=$2 FOR UPDATE")
        .bind(me.id)
        .bind(me.auth_version)
        .fetch_one(&mut *tx)
        .await?;
    appeals::ensure_clear(&mut tx, me.id).await?;
    let list = replace(&s, &mut tx, me.id).await?;
    record(&mut tx, me.id, ip(&h), "security.codes_changed").await?;
    tx.commit().await?;
    Ok(Json(json!({"codes":list})))
}
pub fn routes() -> Router<State> {
    Router::new().route("/account/codes", get(status).post(generate))
}
