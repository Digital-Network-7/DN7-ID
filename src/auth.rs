use crate::crypto::{random, timestep, totp};
use crate::session::issue;
use crate::*;
use axum::{extract::State as S, routing::post};
use rand::Rng;
use sqlx::Row;

pub async fn guest(s: &State, h: &HeaderMap) -> Result<()> {
    match s.viewer(h).await {
        Ok(_) => Err(conflict("本浏览器已有账号登录，请先退出")),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => Ok(()),
        Err(e) => Err(e),
    }
}
pub async fn seed(s: &State, kind: &str, data: Value, label: String) -> Result<Json<Value>> {
    let key = random::<20>().to_vec();
    let generator = totp(key.clone(), label)?;
    let mut payload = data;
    payload["secret"] = json!(hex::encode(key));
    let ticket = s.ticket(kind, &payload, 600).await?;
    let image = generator.get_qr_base64().map_err(|_| busy())?;
    Ok(Json(
        json!({"ticket":ticket,"uri":generator.get_url(),"secret":generator.get_secret_base32(),"image":image}),
    ))
}
async fn setup(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    s.rate("setup", ip(&h), 8, 600).await?;
    let unused = sqlx::query_scalar::<_, bool>("SELECT registrations=0 FROM platform")
        .fetch_one(&s.pool)
        .await?;
    if !unused || !equal(field(&v, "bootstrap"), &s.cfg.bootstrap) {
        return Err(denied());
    }
    seed(&s, "setup", json!({}), "10001".into()).await
}
pub async fn claim_name(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    name: &str,
    id: i64,
) -> Result<()> {
    let reserved = sqlx::query_scalar::<_, bool>(
        "SELECT coalesce((settings->'reserved') ? lower($1), false) FROM platform",
    )
    .bind(name)
    .fetch_one(&mut **tx)
    .await?;
    if reserved {
        return Err(bad("该名称已保留"));
    }
    let result = sqlx::query(
        "INSERT INTO names(normalized,user_id) VALUES (lower($1),$2)
       ON CONFLICT(normalized) DO UPDATE SET user_id=excluded.user_id,expires_at=NULL
       WHERE names.expires_at<=now() OR names.user_id=excluded.user_id",
    )
    .bind(name)
    .bind(id)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(conflict("用户名已被使用或仍在保留期"));
    }
    Ok(())
}
pub fn username(v: &Value) -> Result<&str> {
    let name = required(v, "username", 20)?;
    if !rules::valid_username(name) {
        return Err(bad("请使用 3 至 20 位非纯数字用户名，避开官方保留名称"));
    }
    Ok(name)
}
pub fn password(v: &Value) -> Result<&str> {
    let p = field(v, "password");
    if p != field(v, "confirm") {
        return Err(bad("两次密码输入不一致"));
    }
    Ok(p)
}

async fn register(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    guest(&s, &h).await?;
    s.rate("register", ip(&h), 24, 600).await?;
    let name = username(&v)?;
    let nick = required(&v, "nickname", 40)?;
    let email = field(&v, "email").trim();
    if !email.is_empty() {
        mail::valid_mail(email)?;
        if s.cfg.smtp.is_none() {
            return Err(mail::unavailable());
        }
    }
    let pw = password(&v)?;
    if !flag(&v, "accepted") {
        return Err(bad("注册前请阅读并同意用户协议和隐私政策"));
    }
    let first = sqlx::query_scalar::<_, bool>("SELECT registrations=0 FROM platform")
        .fetch_one(&s.pool)
        .await?;
    let initial = if first {
        let data = s
            .lookup("setup", field(&v, "ticket"), false)
            .await?
            .ok_or_else(denied)?;
        let key = hex::decode(field(&data, "secret")).map_err(|_| invalid_ticket())?;
        let step = timestep(&totp(key.clone(), "10001".into())?, field(&v, "otp"))?;
        Some((s.seal("totp:10001", &key)?, step))
    } else {
        None
    };
    let registration = if first {
        None
    } else {
        Some(risk::registration::inspect(&s, &h, &v).await?)
    };
    let verified = registration.as_ref().and_then(|r| r.email.as_deref());
    let ph = s.password_hash(pw, name).await?;
    let mut tx = s.pool.begin().await?;
    let n = sqlx::query_scalar::<_, i64>("SELECT registrations FROM platform FOR UPDATE")
        .fetch_one(&mut *tx)
        .await?;
    if first != (n == 0) {
        return Err(conflict("初始化已完成，请重新注册"));
    }
    if let Some(record) = &registration {
        record.record(&s, &h, &mut tx).await?;
    }
    let (lo, hi) = rules::id_range(n);
    let mut id = None;
    for _ in 0..48 {
        let candidate = rand::thread_rng().gen_range(lo..=hi);
        let inserted=sqlx::query("INSERT INTO users(id,username,nickname,password_hash,owner,totp,totp_counter,terms,privacy) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8) ON CONFLICT(id) DO NOTHING")
            .bind(candidate).bind(name).bind(nick).bind(&ph).bind(first)
            .bind(initial.as_ref().map(|v|&v.0)).bind(initial.as_ref().map(|v|v.1).unwrap_or(-1))
            .bind(&s.cfg.contract).execute(&mut *tx).await?.rows_affected();
        if inserted == 1 {
            id = Some(candidate);
            break;
        }
    }
    let id = id.ok_or_else(busy)?;
    claim_name(&mut tx, name, id).await?;
    if let Some(address) = verified {
        sqlx::query("UPDATE users SET email=$2 WHERE id=$1")
            .bind(id)
            .bind(address)
            .execute(&mut *tx)
            .await?;
    }
    let backup = if first {
        Some(codes::replace(&s, &mut tx, id).await?)
    } else {
        None
    };
    if first {
        s.take("setup", field(&v, "ticket")).await?;
    }
    sqlx::query("UPDATE platform SET registrations=registrations+1")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO audit(action,user_id,ip) VALUES ('register',$1,$2)")
        .bind(id)
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    session::issue_registration(
        &s,
        &h,
        id,
        flag(&v, "remember"),
        if verified.is_some() { "" } else { email },
        backup,
    )
    .await
}
pub async fn check_otp(s: &State, id: i64, version: i64, secret: &str, code: &str) -> Result<()> {
    let key = s.open(&format!("totp:{id}"), secret)?;
    let step = timestep(&totp(key, id.to_string())?, code)?;
    let result=sqlx::query("UPDATE users SET totp_counter=$1 WHERE id=$2 AND auth_version=$3 AND totp_counter<$1 AND totp=$4")
        .bind(step).bind(id).bind(version).bind(secret).execute(&s.pool).await?;
    if result.rows_affected() != 1 {
        return Err(incorrect());
    }
    Ok(())
}

async fn login(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    guest(&s, &h).await?;
    let login = required(&v, "login", 254)?.to_lowercase();
    let ip_count = s.rate("login-ip", ip(&h), 60, 300).await?;
    let failures: i64 = s
        .redis
        .clone()
        .get::<_, Option<i64>>(s.key("fail", &login))
        .await?
        .unwrap_or(0);
    if failures >= 10 {
        return Err(slow());
    }
    let challenge_after = sqlx::query_scalar::<_, i64>(
        "SELECT coalesce((settings->>'challenge_after')::bigint,3) FROM platform",
    )
    .fetch_one(&s.pool)
    .await?;
    let verification = risk::check(&s, &h, &v, "login").await?;
    if (failures >= challenge_after || ip_count > 14) && !flag(&verification, "interactive") {
        return Err(risk::require_challenge(&s, &h).await?);
    }
    let row=sqlx::query("SELECT id,email,password_hash,auth_version,totp IS NOT NULL AS otp,EXISTS(SELECT 1 FROM security_keys WHERE user_id=u.id) AS keys,
        banned_until>now() AS banned FROM users u WHERE removed_at IS NULL AND (lower(username)=$1 OR lower(email)=$1 OR id=$2)")
        .bind(&login).bind(login.parse::<i64>().unwrap_or(-1)).fetch_optional(&s.pool).await?;
    let encoded = row.as_ref().map(|r| r.get::<String, _>("password_hash"));
    if let Err(e) = s
        .verify_password(field(&v, "password"), encoded.as_deref())
        .await
    {
        if e.0 == StatusCode::UNAUTHORIZED {
            let count = s.rate("fail", &login, 12, 600).await?;
            let uid = row.as_ref().map(|r| r.get("id"));
            s.audit(uid, "login.failed", None, ip(&h), json!({}))
                .await?;
            if count >= 3 {
                tokio::time::sleep(Duration::from_millis(100 * count as u64)).await;
            }
        }
        return Err(e);
    }
    let row = row.ok_or_else(incorrect)?;
    if row.get::<Option<bool>, _>("banned") == Some(true) {
        return Err(denied());
    }
    let id: i64 = row.get("id");
    let ver: i64 = row.get("auth_version");
    let remember = flag(&v, "remember");
    let otp: bool = row.get("otp");
    let keys: bool = row.get("keys");
    let suspicious=sqlx::query_scalar::<_,bool>("SELECT
        (SELECT count(*) FROM audit WHERE user_id=$1 AND action='login.failed' AND at>greatest(
          now()-interval '10 minutes',coalesce((SELECT max(at) FROM audit WHERE user_id=$1 AND action='login'),'-infinity'))) >= $2
        OR ($3<>'' AND EXISTS (SELECT FROM sessions WHERE user_id=$1 AND last_seen>now()-interval '15 minutes' AND region<>'' AND region<>$3))")
        .bind(id).bind(challenge_after).bind(head(&h,"x-dn7-region")).fetch_one(&s.pool).await?;
    if suspicious {
        s.audit(Some(id), "security.login_check", None, ip(&h), json!({}))
            .await?;
    }
    if otp || keys {
        let ticket = s
            .ticket(
                "second",
                &json!({"id":id,"ver":ver,"remember":remember,"ip":ip(&h),"login":login}),
                300,
            )
            .await?;
        return Ok(
            Json(json!({"status":"second","ticket":ticket,"otp":otp,"keys":keys})).into_response(),
        );
    }
    if suspicious {
        let email: Option<String> = row.get("email");
        if let Some(to) = email
            && s.cfg.smtp.is_some()
        {
            s.rate("login-verify", &id.to_string(), 4, 600).await?;
            let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
            let ticket=s.ticket("login-code",&json!({"id":id,"ver":ver,"remember":remember,"ip":ip(&h),"login":login,"code":hash(&code)}),300).await?;
            mail::queue(
                &s,
                id,
                &to,
                "DN7 ID 登录验证",
                &format!("本次登录的验证码为 {code}，5 分钟内有效。请勿转发。"),
            )
            .await?;
            return Ok(Json(json!({"status":"mail_check","ticket":ticket})).into_response());
        }
        return Err(Error(
            StatusCode::FORBIDDEN,
            "additional_verification",
            "检测到异常登录，暂无可用的验证方式。请稍后重试或提交账号申诉。",
        ));
    }
    s.redis.clone().del::<_, ()>(s.key("fail", &login)).await?;
    issue(&s, &h, id, ver, remember).await
}
pub async fn second_complete(s: &State, h: &HeaderMap, t: &Value) -> Result<Response> {
    s.redis
        .clone()
        .del::<_, ()>(s.key("fail", field(t, "login")))
        .await?;
    issue(
        s,
        h,
        number(t, "id")?,
        number(t, "ver")?,
        flag(t, "remember"),
    )
    .await
}
async fn second(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    guest(&s, &h).await?;
    let t = s.take("second", field(&v, "ticket")).await?;
    if field(&t, "ip") != ip(&h) {
        return Err(denied());
    }
    let id = number(&t, "id")?;
    s.rate("second", &id.to_string(), 8, 300).await?;
    if !field(&v, "recovery_code").is_empty() {
        if !codes::consume(
            &s,
            id,
            number(&t, "ver")?,
            field(&v, "recovery_code"),
            ip(&h),
        )
        .await?
        {
            return Err(incorrect());
        }
        return second_complete(&s, &h, &t).await;
    }
    let secret: Option<String> = sqlx::query_scalar("SELECT totp FROM users WHERE id=$1")
        .bind(id)
        .fetch_one(&s.pool)
        .await?;
    check_otp(
        &s,
        id,
        number(&t, "ver")?,
        &secret.ok_or_else(incorrect)?,
        field(&v, "otp"),
    )
    .await?;
    second_complete(&s, &h, &t).await
}
async fn mail_check(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    guest(&s, &h).await?;
    let ticket = required(&v, "ticket", 64)?;
    s.rate("check-login-code", ticket, 5, 300).await?;
    let data = s
        .lookup("login-code", ticket, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    if field(&data, "ip") != ip(&h) || !equal(field(&data, "code"), &hash(field(&v, "code"))) {
        return Err(incorrect());
    }
    s.take("login-code", ticket).await?;
    second_complete(&s, &h, &data).await
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/setup", post(setup))
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/mail_check", post(mail_check))
        .route("/auth/second", post(second))
}
