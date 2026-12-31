use crate::session::Viewer;
use crate::*;
use axum::{extract::State as S, routing::post};
use sqlx::Row;
use webauthn_rs::prelude::{
    CredentialID, DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, WebauthnError,
};

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

async fn start_totp(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    stepup::require(&s, &h, &me, &v, stepup::Action::Totp, "").await?;
    auth::seed(
        &s,
        "enrol",
        json!({"binding":stepup::setup_binding(&s,&h,&me)}),
        me.username,
    )
    .await
}

// Lock the account before credentials. Revalidate the original session and
// account revision after waiting, including during concurrent revocations.
pub(super) async fn lock_account(tx: &mut Tx<'_>, me: &Viewer) -> Result<(Option<Uuid>, bool)> {
    appeals::ensure_clear(tx, me.id).await?;
    sqlx::query_as("SELECT se.passkey_id,se.passkey_skipped FROM users u JOIN sessions se ON se.user_id=u.id
        WHERE u.id=$1 AND u.auth_version=$2 AND se.sid=$3 AND se.proof_epoch=$4 AND se.expires_at>now()
          AND se.last_seen>now()-CASE WHEN se.remembered THEN interval '7 days' ELSE interval '30 minutes' END
          AND u.removed_at IS NULL AND u.deleting_at IS NULL AND (u.banned_until IS NULL OR u.banned_until<=now())
        FOR UPDATE OF se")
        .bind(me.id).bind(me.auth_version).bind(&me.sid).bind(me.window.proof_epoch).fetch_optional(&mut **tx).await?.ok_or_else(invalid_ticket)
}

async fn record(tx: &mut Tx<'_>, me: &Viewer, h: &HeaderMap, action: &str) -> Result<()> {
    sqlx::query("INSERT INTO audit(user_id,action,ip) VALUES($1,$2,$3)")
        .bind(me.id)
        .bind(action)
        .bind(ip(h))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn setup_limit() -> Error {
    Error(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "验证尝试次数已用完，请重新设置验证器。",
    )
}

async fn finish_totp(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let ticket = field(&v, "ticket");
    let data = s
        .lookup("enrol", ticket, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    if data["binding"] != stepup::setup_binding(&s, &h, &me) {
        return Err(invalid_ticket());
    }
    let attempts = s
        .rate("enrol-attempts", ticket, 8, 600)
        .await
        .map_err(|e| {
            if e.0 == StatusCode::TOO_MANY_REQUESTS {
                setup_limit()
            } else {
                e
            }
        })?;
    let secret = hex::decode(field(&data, "secret")).map_err(|_| invalid_ticket())?;
    let step = crypto::timestep(
        &crypto::totp(secret.clone(), me.username.clone())?,
        field(&v, "otp"),
    )
    .map_err(|_| {
        if attempts >= 8 {
            setup_limit()
        } else {
            auth::wrong_otp()
        }
    })?;
    let protected = s.seal(&format!("totp:{}", me.id), &secret)?;
    let mut tx = s.pool.begin().await?;
    let (_, signed_out) = lock_account(&mut tx, &me).await?;
    s.take("enrol", ticket).await?;
    sqlx::query("UPDATE users SET totp=$1,totp_counter=$2,auth_version=auth_version+1 WHERE id=$3")
        .bind(protected)
        .bind(step)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND sid<>$2")
        .bind(me.id)
        .bind(&me.sid)
        .execute(&mut *tx)
        .await?;
    let mut response = codes::on_enrol(&s, &mut tx, &me).await?;
    if signed_out {
        response.0["signed_out"] = json!(true);
    }
    record(&mut tx, &me, &h, "security.totp").await?;
    tx.commit().await?;
    Ok(response)
}

async fn remove_totp(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    if field(&v, "id") != "totp" || !me.totp_enabled {
        return Err(bad("验证器未开启"));
    }
    if me.system_admin || me.operator {
        return Err(conflict("管理员必须保留验证器"));
    }
    stepup::require(&s, &h, &me, &v, stepup::Action::TotpRemove, "").await?;
    let mut tx = s.pool.begin().await?;
    let (_, signed_out) = lock_account(&mut tx, &me).await?;
    sqlx::query("UPDATE users SET totp=NULL,totp_counter=-1,auth_version=auth_version+1 WHERE id=$1 AND NOT dn7_protected(id) RETURNING id")
        .bind(me.id).fetch_one(&mut *tx).await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1")
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    record(&mut tx, &me, &h, "security.removed").await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true,"signed_out":signed_out})))
}

async fn list(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let items = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',k.id,'label',k.label,'created_at',k.created_at,
          'last_used_at',k.last_used_at,'skip_second',k.skip_second AND NOT dn7_protected(k.user_id),
          'current',coalesce(se.passkey_id=k.id,false),
          'current_skipped',se.passkey_skipped AND se.passkey_id=k.id)
         FROM passkeys k JOIN sessions se ON se.user_id=k.user_id AND se.sid=$2
         WHERE k.user_id=$1 ORDER BY k.created_at,k.id",
    )
    .bind(me.id)
    .bind(&me.sid)
    .fetch_all(&s.pool)
    .await?;
    Ok(Json(json!({"items":items})))
}

fn full() -> Error {
    bad("每个账号最多添加十把通行密钥")
}
fn duplicate() -> Error {
    conflict("这把通行密钥已添加，请使用其他通行密钥。")
}
fn missing() -> Error {
    bad("通行密钥不存在或已移除")
}
fn add_failed() -> Error {
    bad("通行密钥添加未完成，请重试。")
}
fn login_failed() -> Error {
    Error(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "通行密钥验证未完成。请重试或使用密码登录。",
    )
}

async fn start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    if me.passkeys >= 10 {
        return Err(full());
    }
    stepup::require(&s, &h, &me, &v, stepup::Action::PasskeyAdd, "").await?;
    let handle: Uuid =
        sqlx::query_scalar("SELECT handle FROM users WHERE id=$1 AND auth_version=$2")
            .bind(me.id)
            .bind(me.auth_version)
            .fetch_one(&s.pool)
            .await?;
    let current = sqlx::query_scalar::<_, sqlx::types::Json<Passkey>>(
        "SELECT data FROM passkeys WHERE user_id=$1",
    )
    .bind(me.id)
    .fetch_all(&s.pool)
    .await?;
    let exclude: Vec<CredentialID> = current.iter().map(|k| k.cred_id().clone()).collect();
    let (options, state) = s
        .webauthn
        .start_passkey_registration(handle, &me.username, &me.nickname, Some(exclude))
        .map_err(|_| busy())?;
    // webauthn-rs requires UV but defaults to opportunistic discoverability.
    // Request resident storage from both modern and older browsers.
    let mut options = json!(options);
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = json!("required");
    selection["requireResidentKey"] = json!(true);
    options["publicKey"]["timeout"] = json!(180000);
    let ticket = s
        .ticket(
            "passkey-register",
            &json!({
                "binding":stepup::setup_binding(&s,&h,&me),"state":state
            }),
            180,
        )
        .await?;
    Ok(Json(json!({"ticket":ticket,"options":options})))
}

async fn finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let label = required(&v, "label", 48)?;
    let data = s.take("passkey-register", field(&v, "ticket")).await?;
    if data["binding"] != stepup::setup_binding(&s, &h, &me) {
        return Err(invalid_ticket());
    }
    let state: PasskeyRegistration = serde_json::from_value(data["state"].clone())?;
    let response: RegisterPublicKeyCredential =
        serde_json::from_value(v["credential"].clone()).map_err(|_| add_failed())?;
    if response.type_ != "public-key"
        || response.extensions.cred_props.as_ref().and_then(|p| p.rk) == Some(false)
    {
        return Err(add_failed());
    }
    let key = s
        .webauthn
        .finish_passkey_registration(&response, &state)
        .map_err(|e| match e {
            WebauthnError::CredentialAlreadyExists
            | WebauthnError::CredentialExcludedFromRequest => duplicate(),
            _ => add_failed(),
        })?;
    if key.cred_id().as_slice() != response.raw_id.as_slice() {
        return Err(add_failed());
    }
    let mut tx = s.pool.begin().await?;
    lock_account(&mut tx, &me).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id=$1")
        .bind(me.id)
        .fetch_one(&mut *tx)
        .await?;
    if count >= 10 {
        return Err(full());
    }
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO passkeys(credential,user_id,label,data) VALUES($1,$2,$3,$4)
        ON CONFLICT(credential) DO NOTHING RETURNING id",
    )
    .bind(crypto::enc(key.cred_id()))
    .bind(me.id)
    .bind(label)
    .bind(json!(key))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(duplicate)?;
    changed(&mut tx, &me, &h, "security.passkey_added").await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true,"id":inserted})))
}

async fn changed(tx: &mut Tx<'_>, me: &Viewer, h: &HeaderMap, action: &str) -> Result<()> {
    sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE id=$1")
        .bind(me.id)
        .execute(&mut **tx)
        .await?;
    record(tx, me, h, action).await
}

pub(super) fn allow_exemption(me: &Viewer) -> Result<()> {
    if me.system_admin || me.operator {
        return Err(conflict("管理员登录时必须完成二次验证。"));
    }
    Ok(())
}

async fn update(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let key = Uuid::parse_str(field(&v, "id")).map_err(|_| missing())?;
    match (v.get("label"), v.get("skip_second")) {
        (Some(Value::String(_)), None) | (None, Some(Value::Bool(false))) => {}
        (None, Some(Value::Bool(true))) => {
            allow_exemption(&me)?;
            stepup::require(
                &s,
                &h,
                &me,
                &v,
                stepup::Action::PasskeyEnable,
                field(&v, "id"),
            )
            .await?;
        }
        _ => return Err(bad("请检查通行密钥设置")),
    }
    let mut tx = s.pool.begin().await?;
    let (current, skipped) = lock_account(&mut tx, &me).await?;
    let (label, enabled): (String, bool) = sqlx::query_as(
        "SELECT label,skip_second FROM passkeys WHERE user_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(me.id)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(missing)?;
    let mut signed_out = false;
    match (v.get("label"), v.get("skip_second")) {
        (Some(_), None) => {
            let next = required(&v, "label", 48)?;
            if next != label {
                sqlx::query("UPDATE passkeys SET label=$3 WHERE user_id=$1 AND id=$2")
                    .bind(me.id)
                    .bind(key)
                    .bind(next)
                    .execute(&mut *tx)
                    .await?;
                record(&mut tx, &me, &h, "security.passkey_renamed").await?;
            }
        }
        (None, Some(Value::Bool(next))) => {
            if *next && !me.totp_enabled {
                return Err(conflict("请先开启验证器"));
            }
            if *next != enabled {
                // Recheck after locking the account in case a grant was queued.
                let changed_key = sqlx::query(
                    "UPDATE passkeys SET skip_second=$3 WHERE user_id=$1 AND id=$2
                     AND (NOT $3 OR NOT dn7_protected(user_id))",
                )
                .bind(me.id)
                .bind(key)
                .bind(next)
                .execute(&mut *tx)
                .await?;
                if changed_key.rows_affected() != 1 {
                    return Err(conflict("管理员登录时必须完成二次验证。"));
                }
                let action = if *next {
                    "security.passkey_enabled"
                } else {
                    sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND passkey_id=$2 AND passkey_skipped")
                        .bind(me.id).bind(key).execute(&mut *tx).await?;
                    signed_out = current == Some(key) && skipped;
                    "security.passkey_disabled"
                };
                changed(&mut tx, &me, &h, action).await?;
            }
        }
        _ => return Err(bad("请检查通行密钥设置")),
    }
    tx.commit().await?;
    Ok(Json(json!({"ok":true,"signed_out":signed_out})))
}

async fn remove(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let key = Uuid::parse_str(field(&v, "id")).map_err(|_| missing())?;
    stepup::require(
        &s,
        &h,
        &me,
        &v,
        stepup::Action::PasskeyRemove,
        field(&v, "id"),
    )
    .await?;
    let mut tx = s.pool.begin().await?;
    let (current, _) = lock_account(&mut tx, &me).await?;
    let deleted = sqlx::query("DELETE FROM passkeys WHERE user_id=$1 AND id=$2")
        .bind(me.id)
        .bind(key)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(missing());
    }
    changed(&mut tx, &me, &h, "security.passkey_removed").await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true,"signed_out":current==Some(key)})))
}

const LOGIN_CHALLENGE_SECONDS: u64 = 180;

// The caller chooses the browser mediation mode. Only public options leave
// the server; the verification state travels inside a sealed one-use ticket.
pub(super) async fn login_challenge(s: &State) -> Result<(Value, Value)> {
    let (mut options, state) = s
        .webauthn
        .start_discoverable_authentication()
        .map_err(|_| busy())?;
    options.mediation = None;
    options.public_key.timeout = Some((LOGIN_CHALLENGE_SECONDS * 1000) as u32);
    let generation: i64 = sqlx::query_scalar("SELECT nextval('passkey_generation')")
        .fetch_one(&s.pool)
        .await?;
    let expires = chrono::Utc::now().timestamp() + LOGIN_CHALLENGE_SECONDS as i64;
    Ok((
        json!(options),
        json!({"state":state,"generation":generation,"expires":expires}),
    ))
}

pub(crate) async fn login_start(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    auth::login_gate(&s, &h, &v).await?;
    let (options, mut data) = login_challenge(&s).await?;
    data["bind"] = json!(risk::binding(&s, &h)?);
    data["remember"] = json!(flag(&v, "remember"));
    let ticket = s
        .ticket("passkey-login", &data, LOGIN_CHALLENGE_SECONDS)
        .await?;
    Ok(Json(json!({"ticket":ticket,"options":options})))
}

pub(crate) async fn login_finish(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let (mut data, remember, bind) = if v.get("human_ticket").is_some() {
        if v.get("ticket").is_some() {
            return Err(invalid_ticket());
        }
        // AutoFill waits without spending a login attempt. Only a selection
        // enters the same login gate used for an explicit sign-in.
        let mut proof = auth::login_gate(&s, &h, &v).await?;
        let data = proof["passkey"].take();
        if data["expires"]
            .as_i64()
            .is_none_or(|end| end <= chrono::Utc::now().timestamp())
        {
            return Err(invalid_ticket());
        }
        (data, flag(&v, "remember"), field(&proof, "bind").to_owned())
    } else {
        auth::guest(&s, &h).await?;
        let data = s.take("passkey-login", field(&v, "ticket")).await?;
        let bind = risk::binding(&s, &h).map_err(|_| denied())?;
        if field(&data, "bind") != bind {
            return Err(denied());
        }
        let remember = flag(&data, "remember");
        (data, remember, bind)
    };
    let state: DiscoverableAuthentication = serde_json::from_value(data["state"].take())?;
    let response: PublicKeyCredential =
        serde_json::from_value(v["credential"].clone()).map_err(|_| login_failed())?;
    if response.type_ != "public-key" {
        return Err(login_failed());
    }
    let (handle, credential) = s
        .webauthn
        .identify_discoverable_authentication(&response)
        .map_err(|_| login_failed())?;
    let mut tx = s.pool.begin().await?;
    let (id,ver):(i64,i64)=sqlx::query_as("SELECT id,auth_version FROM users WHERE handle=$1
        AND passkey_generation<$2 AND removed_at IS NULL AND (banned_until IS NULL OR banned_until<=now()) FOR UPDATE")
        .bind(handle).bind(number(&data,"generation")?).fetch_optional(&mut *tx).await?.ok_or_else(login_failed)?;
    let row = sqlx::query(
        "SELECT id,data,skip_second FROM passkeys WHERE user_id=$1 AND credential=$2 FOR UPDATE",
    )
    .bind(id)
    .bind(crypto::enc(credential))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(login_failed)?;
    let key_id: Uuid = row.get("id");
    let mut key: Passkey = serde_json::from_value(row.get("data")).map_err(|_| busy())?;
    let result = s
        .webauthn
        .finish_discoverable_authentication(&response, state, &[DiscoverableKey::from(&key)])
        .map_err(|_| login_failed())?;
    if !result.user_verified() {
        return Err(login_failed());
    }
    key.update_credential(&result).ok_or_else(login_failed)?;
    sqlx::query("UPDATE passkeys SET data=$1,last_used_at=now() WHERE id=$2")
        .bind(json!(key))
        .bind(key_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    auth::after_primary(
        &s,
        &h,
        auth::Login {
            id,
            ver,
            remember,
            bind,
            login: None,
            passkey: Some(key_id),
            skipped: row.get("skip_second"),
            recent: false,
            suspicious: false,
        },
    )
    .await
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/account/totp/start", post(start_totp))
        .route("/account/totp/finish", post(finish_totp))
        .route("/account/factors/remove", post(remove_totp))
        .route("/account/passkeys", get(list))
        .route("/account/passkeys/start", post(start))
        .route("/account/passkeys/finish", post(finish))
        .route("/account/passkeys/update", post(update))
        .route("/account/passkeys/remove", post(remove))
        .route("/auth/passkey/start", post(login_start))
        .route("/auth/passkey/finish", post(login_finish))
}
