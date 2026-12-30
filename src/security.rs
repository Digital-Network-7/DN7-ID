use crate::account::fresh;
use crate::*;
use axum::{extract::State as S, routing::post};
use sqlx::Row;
use webauthn_rs::prelude::{
    CredentialID, PublicKeyCredential, RegisterPublicKeyCredential, SecurityKey,
    SecurityKeyAuthentication, SecurityKeyRegistration,
};

async fn start_totp(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    fresh(&s, &h, &me, &v).await?;
    auth::seed(
        &s,
        "enrol",
        json!({"id":me.id,"sid":me.sid,"ver":me.auth_version}),
        me.username,
    )
    .await
}
async fn finish_totp(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let data = s.take("enrol", field(&v, "ticket")).await?;
    if field(&data, "sid") != me.sid || number(&data, "ver")? != me.auth_version {
        return Err(denied());
    }
    let secret = hex::decode(field(&data, "secret")).map_err(|_| invalid_ticket())?;
    let step = crypto::timestep(
        &crypto::totp(secret.clone(), me.username.clone())?,
        field(&v, "otp"),
    )?;
    let protected = s.seal(&format!("totp:{}", me.id), &secret)?;
    let mut tx = s.pool.begin().await?;
    appeals::ensure_clear(&mut tx, me.id).await?;
    sqlx::query("UPDATE users SET totp=$1,totp_counter=$2,auth_version=auth_version+1 WHERE id=$3 AND auth_version=$4 RETURNING id")
        .bind(protected).bind(step).bind(me.id).bind(me.auth_version).fetch_one(&mut *tx).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND sid<>$2")
        .bind(me.id)
        .bind(&me.sid)
        .execute(&mut *tx)
        .await?;
    let response = codes::on_enrol(&s, &mut tx, &me).await?;
    tx.commit().await?;
    s.audit(Some(me.id), "security.totp", None, ip(&h), json!({}))
        .await?;
    Ok(response)
}
async fn remove_factor(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    fresh(&s, &h, &me, &v).await?;
    let mut tx = s.pool.begin().await?;
    appeals::ensure_clear(&mut tx, me.id).await?;
    let r=sqlx::query("SELECT owner,totp IS NOT NULL AS otp FROM users WHERE id=$1 AND auth_version=$2 FOR UPDATE")
            .bind(me.id).bind(me.auth_version).fetch_one(&mut *tx).await?;
    if field(&v, "id") == "totp" {
        sqlx::query("UPDATE users SET totp=NULL,totp_counter=-1 WHERE id=$1")
            .bind(me.id)
            .execute(&mut *tx)
            .await?;
    } else {
        let key = Uuid::parse_str(field(&v, "id")).map_err(|_| bad("安全密钥不存在"))?;
        sqlx::query("DELETE FROM security_keys WHERE user_id=$1 AND id=$2 RETURNING id")
            .bind(me.id)
            .bind(key)
            .fetch_one(&mut *tx)
            .await?;
    }
    if r.get::<bool,_>("owner")&&!sqlx::query_scalar::<_,bool>("SELECT totp IS NOT NULL OR EXISTS (SELECT 1 FROM security_keys WHERE user_id=$1) FROM users WHERE id=$1").bind(me.id).fetch_one(&mut *tx).await?{
        return Err(conflict("超级管理员至少要保留一种二次验证方式"))
    }
    sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE id=$1")
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1 AND NOT EXISTS(SELECT 1 FROM security_keys WHERE user_id=$1)
      AND NOT EXISTS(SELECT 1 FROM users WHERE id=$1 AND totp IS NOT NULL)").bind(me.id).execute(&mut *tx).await?;
    tx.commit().await?;
    s.audit(Some(me.id), "security.removed", None, ip(&h), json!({}))
        .await?;
    Ok(ok())
}
async fn keys(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'label',label,'created_at',created_at) FROM security_keys WHERE user_id=$1 ORDER BY created_at")
        .bind(me.id).fetch_all(&s.pool).await?;
    Ok(Json(json!({"items":items})))
}
async fn key_data(s: &State, uid: i64) -> Result<Vec<SecurityKey>> {
    sqlx::query_scalar::<_, Value>("SELECT data FROM security_keys WHERE user_id=$1")
        .bind(uid)
        .fetch_all(&s.pool)
        .await?
        .into_iter()
        .map(|v| serde_json::from_value(v).map_err(|_| busy()))
        .collect()
}
async fn key_start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    fresh(&s, &h, &me, &v).await?;
    let handle = sqlx::query_scalar::<_, Uuid>("SELECT handle FROM users WHERE id=$1")
        .bind(me.id)
        .fetch_one(&s.pool)
        .await?;
    let current = key_data(&s, me.id).await?;
    if current.len() >= 10 {
        return Err(bad("每个账号最多绑定十把安全密钥"));
    }
    let exclude: Vec<CredentialID> = current.iter().map(|k| k.cred_id().clone()).collect();
    let (options, challenge) = s
        .webauthn
        .start_securitykey_registration(
            handle,
            &me.username,
            &me.nickname,
            Some(exclude),
            None,
            None,
        )
        .map_err(|_| busy())?;
    let ticket = s
        .ticket(
            "addkey",
            &json!({"sid":me.sid,"ver":me.auth_version,"state":challenge}),
            240,
        )
        .await?;
    Ok(Json(json!({"ticket":ticket,"options":options})))
}
async fn key_finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let label = required(&v, "label", 48)?;
    let data = s.take("addkey", field(&v, "ticket")).await?;
    if field(&data, "sid") != me.sid || number(&data, "ver")? != me.auth_version {
        return Err(denied());
    }
    let state: SecurityKeyRegistration = serde_json::from_value(data["state"].clone())?;
    let response: RegisterPublicKeyCredential = serde_json::from_value(v["credential"].clone())?;
    let key = s
        .webauthn
        .finish_securitykey_registration(&response, &state)
        .map_err(|_| incorrect())?;
    let cred = crypto::enc(key.cred_id());
    let mut tx = s.pool.begin().await?;
    appeals::ensure_clear(&mut tx, me.id).await?;
    sqlx::query(
        "UPDATE users SET auth_version=auth_version+1 WHERE id=$1 AND auth_version=$2 RETURNING id",
    )
    .bind(me.id)
    .bind(me.auth_version)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO security_keys(credential,user_id,label,data) VALUES($1,$2,$3,$4)")
        .bind(cred)
        .bind(me.id)
        .bind(label)
        .bind(json!(key))
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND sid<>$2")
        .bind(me.id)
        .bind(&me.sid)
        .execute(&mut *tx)
        .await?;
    let response = codes::on_enrol(&s, &mut tx, &me).await?;
    tx.commit().await?;
    s.audit(Some(me.id), "security.added", None, ip(&h), json!({}))
        .await?;
    Ok(response)
}

async fn verify_start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let mut challenge = if !field(&v, "ticket").is_empty() {
        auth::guest(&s, &h).await?;
        let proof = s.take("second", field(&v, "ticket")).await?;
        if field(&proof, "ip") != ip(&h) {
            return Err(denied());
        }
        proof
    } else {
        let me = s.viewer(&h).await?;
        json!({"id":me.id,"ver":me.auth_version,"sid":me.sid,"ip":ip(&h)})
    };
    let id = number(&challenge, "id")?;
    s.rate("second", &id.to_string(), 8, 300).await?;
    let (request, state) = s
        .webauthn
        .start_securitykey_authentication(&key_data(&s, id).await?)
        .map_err(|_| incorrect())?;
    challenge["state"] = json!(state);
    let k = s.ticket("webauthn", &challenge, 180).await?;
    Ok(Json(json!({"options":request,"ticket":k})))
}
async fn verify_finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    let data = s.take("webauthn", field(&v, "ticket")).await?;
    if field(&data, "ip") != ip(&h) {
        return Err(denied());
    }
    let id = number(&data, "id")?;
    let state: SecurityKeyAuthentication = serde_json::from_value(data["state"].clone())?;
    let response: PublicKeyCredential = serde_json::from_value(v["credential"].clone())?;
    let result = s
        .webauthn
        .finish_securitykey_authentication(&response, &state)
        .map_err(|_| incorrect())?;
    let cred = crypto::enc(result.cred_id());
    let mut tx = s.pool.begin().await?;
    let raw = sqlx::query_scalar::<_, Value>(
        "SELECT data FROM security_keys WHERE credential=$1 AND user_id=$2 FOR UPDATE",
    )
    .bind(&cred)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let mut key: SecurityKey = serde_json::from_value(raw)?;
    key.update_credential(&result).ok_or_else(incorrect)?;
    sqlx::query("UPDATE security_keys SET data=$1 WHERE credential=$2 AND user_id=$3")
        .bind(json!(key))
        .bind(&cred)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if let Some(sid) = data["sid"].as_str() {
        let me = s.viewer(&h).await?;
        if me.sid != sid || me.auth_version != number(&data, "ver")? {
            return Err(denied());
        }
        let proof = s
            .ticket(
                "keyproof",
                &json!({"sid":sid,"ip":ip(&h),"ver":me.auth_version}),
                90,
            )
            .await?;
        Ok(Json(json!({"proof":proof})).into_response())
    } else {
        auth::guest(&s, &h).await?;
        auth::second_complete(&s, &h, &data).await
    }
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/account/totp/start", post(start_totp))
        .route("/account/totp/finish", post(finish_totp))
        .route("/account/keys", get(keys))
        .route("/account/keys/start", post(key_start))
        .route("/account/keys/finish", post(key_finish))
        .route("/account/factors/remove", post(remove_factor))
        .route("/auth/key/start", post(verify_start))
        .route("/auth/key/finish", post(verify_finish))
}
