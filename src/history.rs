//! Evidence is scoped to a user. Retain sealed password hashes, never plaintext.
use crate::*;
type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

pub(crate) fn digest(s: &State, id: i64, kind: &str, value: &str) -> String {
    risk::tag(s, &format!("evidence-{id}-{kind}"), value)
}
pub(crate) async fn remember(
    s: &State,
    tx: &mut Tx<'_>,
    id: i64,
    kind: &str,
    value: &str,
) -> Result<()> {
    let data = digest(s, id, kind, value);
    sqlx::query(
        "INSERT INTO account_history(user_id,kind,value) VALUES($1,$2,$3)
      ON CONFLICT(user_id,kind,value) DO UPDATE SET at=now()",
    )
    .bind(id)
    .bind(kind)
    .bind(data)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
pub(crate) async fn login(s: &State, h: &HeaderMap, tx: &mut Tx<'_>, id: i64) -> Result<()> {
    let device = risk::device(s, h).map(|dev| digest(s, id, "device", &dev));
    let network = digest(s, id, "network", ip(h));
    sqlx::query(
        "INSERT INTO account_history(user_id,kind,value)
        SELECT $1,kind,value FROM (VALUES ('network',$2::text),('device',$3::text)) AS d(kind,value)
        WHERE value IS NOT NULL ON CONFLICT(user_id,kind,value) DO UPDATE SET at=now()
        WHERE account_history.at<now()-interval '1 hour'",
    )
    .bind(id)
    .bind(network)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
pub(crate) async fn retire(s: &State, tx: &mut Tx<'_>, id: i64, version: i64) -> Result<()> {
    let prev = sqlx::query_scalar::<_, String>(
        "SELECT password_hash FROM users WHERE id=$1 AND auth_version=$2
      AND removed_at IS NULL AND deleting_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .bind(version)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(invalid_ticket)?;
    let value = s.seal(&format!("previous:{id}"), prev.as_bytes())?;
    sqlx::query("INSERT INTO account_history(user_id,kind,value) VALUES ($1,'password',$2)")
        .bind(id)
        .bind(value)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "DELETE FROM account_history WHERE id IN (SELECT id FROM account_history WHERE user_id=$1
        AND kind='password' ORDER BY at DESC,id DESC OFFSET 5)",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
pub(crate) async fn clear_secrets(tx: &mut Tx<'_>, id: i64) -> Result<()> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM account_history WHERE user_id=$1 AND kind='password'")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
