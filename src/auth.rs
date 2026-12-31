use crate::crypto::{random, timestep, totp};
use crate::protection::window::{Attempt, Check};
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

pub(crate) async fn register(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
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
    if h.contains_key("x-dn7-direct")
        && (first || (!email.is_empty() && field(&v, "email_ticket").is_empty()))
    {
        return Err(denied());
    }
    let initial = if first {
        let data = s
            .lookup("setup", field(&v, "ticket"), false)
            .await?
            .ok_or_else(denied)?;
        let key = hex::decode(field(&data, "secret")).map_err(|_| invalid_ticket())?;
        let step = timestep(&totp(key.clone(), "10001".into())?, field(&v, "otp"))
            .map_err(|_| wrong_otp())?;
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
    let ph = s.password_hash(pw, name, Some(network(&h))).await?;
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
        let inserted=sqlx::query("INSERT INTO users(id,username,nickname,password_hash,system_admin,totp,totp_counter,terms,privacy) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8) ON CONFLICT(id) DO NOTHING")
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
    sqlx::query(
        "INSERT INTO audit(action,user_id,ip,detail,target) VALUES ('register',$1,$2,$3,$4)",
    )
    .bind(id)
    .bind(ip(&h))
    .bind(session::login_detail(&h, json!({})))
    .bind(h.get("x-dn7-app").and_then(|v| v.to_str().ok()))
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
pub(super) fn wrong_otp() -> Error {
    Error(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "动态验证码不正确，请输入验证器中当前显示的验证码。",
    )
}
fn expired() -> Error {
    bad("本次登录验证已失效，请重新登录。")
}
fn exhausted() -> Error {
    Error(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "验证尝试次数已用完，请稍后重新登录。",
    )
}

pub async fn check_otp(s: &State, id: i64, version: i64, secret: &str, code: &str) -> Result<()> {
    let mut conn = s.pool.acquire().await?;
    otp_on(s, &mut conn, id, version, secret, code).await
}

async fn otp_on(
    s: &State,
    conn: &mut sqlx::PgConnection,
    id: i64,
    version: i64,
    secret: &str,
    code: &str,
) -> Result<()> {
    let key = s.open(&format!("totp:{id}"), secret)?;
    let step = timestep(&totp(key, id.to_string())?, code).map_err(|_| wrong_otp())?;
    let result=sqlx::query("UPDATE users SET totp_counter=$1 WHERE id=$2 AND auth_version=$3 AND totp_counter<$1 AND totp=$4")
        .bind(step).bind(id).bind(version).bind(secret).execute(&mut *conn).await?;
    if result.rows_affected() != 1 {
        // A valid code cannot be reused to confirm a second action. A concurrent
        // change of credentials must restart the verification instead.
        let used: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM users WHERE id=$1 AND auth_version=$2 AND totp=$3 AND totp_counter>=$4)")
            .bind(id).bind(version).bind(secret).bind(step).fetch_one(&mut *conn).await?;
        if !used {
            return Err(invalid_ticket());
        }
        return Err(Error(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "此动态验证码已用过，请等待验证器显示新验证码。",
        ));
    }
    Ok(())
}

// Reject untrusted requests before resolving any account identifier. Only a
// server-issued, single-use challenge result may satisfy an escalated check.
pub(super) async fn login_gate(s: &State, h: &HeaderMap, v: &Value) -> Result<Value> {
    guest(s, h).await?;
    let ip_count = s.rate("login-ip", ip(h), 240, 300).await?;
    let verification = risk::check(s, h, v, "login").await?;
    let interactive = flag(&verification, "interactive");
    if ip_count > 14 && !interactive {
        return Err(risk::require_challenge(s, h).await?);
    }
    Ok(verification)
}

// All identifiers of a real account share one budget. Missing accounts still
// go through the same challenge, pacing and dummy password verification.
pub(super) fn failure_subject(account: Option<i64>, login: &str) -> String {
    match account {
        Some(id) => format!("user:{id}"),
        None => match login.parse::<i64>() {
            Ok(number) => format!("unknown:{number}"),
            Err(_) => format!("unknown:{login}"),
        },
    }
}

fn retry_interval(failures: i64) -> Option<i64> {
    match failures {
        ..10 => None,
        10..=11 => Some(5),
        12..=14 => Some(15),
        _ => Some(30),
    }
}

// Keep pacing for unrecognized devices across networks without exhausting
// the path for a previously successful device belonging to this account.
pub(crate) async fn retry_login(
    s: &State,
    h: &HeaderMap,
    uid: Option<i64>,
    subject: &str,
    seconds: i64,
) -> Result<()> {
    let id = uid.unwrap_or(-1);
    let dev = risk::device(s, h).map(|v| history::digest(s, id, "device", &v));
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM account_history a JOIN users u ON u.id=a.user_id
      WHERE a.user_id=$1 AND a.kind='device' AND a.value=$2 AND a.at>now()-interval '90 days'
        AND u.created_at<=now()-interval '1 day' AND u.removed_at IS NULL)",
    )
    .bind(id)
    .bind(&dev)
    .fetch_one(&s.pool)
    .await?;
    if let Some(dev) = dev.filter(|_| known) {
        s.rate("retry-history", &dev, 1, seconds).await?;
        s.rate("retry-returning", subject, 3, seconds).await?;
    } else {
        s.rate(
            "retry-source",
            &format!("{subject}|{}", network(h)),
            1,
            seconds,
        )
        .await?;
        s.rate("login-retry", subject, 4, seconds).await?;
    }
    Ok(())
}

pub(crate) async fn login(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    let login = required(&v, "login", 254)?.to_lowercase();
    let interactive = flag(&login_gate(&s, &h, &v).await?, "interactive");
    let row = sqlx::query(
        "SELECT u.id,u.auth_version,
          CASE WHEN u.banned_until IS NULL OR u.banned_until<=now() THEN u.password_hash END AS password_hash,
          coalesce((p.settings->>'challenge_after')::bigint,3) AS challenge_after
         FROM platform p LEFT JOIN users u ON u.removed_at IS NULL
           AND (lower(u.username)=$1 OR lower(u.email)=$1 OR u.id=$2)",
    )
    .bind(&login)
    .bind(login.parse::<i64>().unwrap_or(-1))
    .fetch_one(&s.pool)
    .await?;
    let uid: Option<i64> = row.get("id");
    let subject = failure_subject(uid, &login);
    let failures = s
        .redis
        .clone()
        .get::<_, Option<i64>>(s.key("fail", &subject))
        .await?
        .unwrap_or(0);
    if failures >= row.get::<i64, _>("challenge_after") && !interactive {
        return Err(risk::require_challenge(&s, &h).await?);
    }
    if let Some(seconds) = retry_interval(failures) {
        retry_login(&s, &h, uid, &subject, seconds).await?;
    }
    let encoded: Option<String> = row.get("password_hash");
    if let Err(e) = s
        .verify_login_password(network(&h), field(&v, "password"), encoded.as_deref())
        .await
    {
        if e.0 == StatusCode::UNAUTHORIZED {
            // Read the limit only before password work, never change the
            // response for a failed password based on the resulting count.
            s.rate("fail", &subject, i64::MAX, 600).await?;
            s.audit(
                uid,
                "login.failed",
                h.get("x-dn7-app").and_then(|v| v.to_str().ok()),
                ip(&h),
                session::login_detail(&h, json!({"language":locale::language(&h)})),
            )
            .await?;
            return Err(incorrect());
        }
        return Err(e);
    }
    let proof = Login {
        id: uid.ok_or_else(incorrect)?,
        ver: row.get("auth_version"),
        remember: flag(&v, "remember"),
        bind: risk::binding(&s, &h)?,
        login: Some(subject),
        passkey: None,
        skipped: false,
        recent: false,
        suspicious: false,
    };
    after_primary(&s, &h, proof).await
}

// Built only after server-side verification and kept in sealed, single-use
// tickets. Never deserialize this type from a browser request.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Login {
    pub id: i64,
    pub ver: i64,
    pub remember: bool,
    pub bind: String,
    pub login: Option<String>,
    pub passkey: Option<Uuid>,
    pub skipped: bool,
    #[serde(default)]
    pub recent: bool,
    #[serde(default)]
    pub suspicious: bool,
}

impl Login {
    pub fn require_browser(&self, s: &State, h: &HeaderMap) -> Result<()> {
        if risk::binding(s, h).as_deref().ok() != Some(self.bind.as_str()) {
            return Err(denied());
        }
        Ok(())
    }
    async fn complete(self, s: &State, h: &HeaderMap) -> Result<Response> {
        // A password alone must never clear the failure window when a
        // second factor is still pending. Ignore any legacy ticket alias.
        let subject = failure_subject(Some(self.id), "");
        let response = issue(s, h, self).await?;
        let counters = [s.key("fail", &subject), s.key("login-retry", &subject)];
        if s.redis.clone().del::<_, ()>(&counters[..]).await.is_err() {
            tracing::warn!("login counters will expire on their own");
        }
        Ok(response)
    }
}

pub(super) async fn after_primary(s: &State, h: &HeaderMap, mut proof: Login) -> Result<Response> {
    // Re-read policy, authenticator and account state after verifying the
    // primary credential. A version change also invalidates pending tickets.
    let id = proof.id;
    let row=sqlx::query("SELECT u.totp IS NOT NULL AS otp,u.email,dn7_protected(u.id) AS protected,
        (SELECT count(*) FROM audit WHERE user_id=$1 AND action='login.failed' AND at>greatest(
          now()-interval '10 minutes',coalesce((SELECT max(at) FROM audit WHERE user_id=$1 AND action='login'),'-infinity')))
            >= coalesce((p.settings->>'challenge_after')::bigint,3) AS repeated_failures,
        ($3<>'' AND EXISTS (SELECT FROM sessions WHERE user_id=$1 AND last_seen>now()-interval '15 minutes' AND region<>'' AND region<>$3))
            AS region_changed FROM users u CROSS JOIN platform p WHERE u.id=$1 AND u.auth_version=$2
            AND u.removed_at IS NULL AND (u.banned_until IS NULL OR u.banned_until<=now())")
        .bind(id).bind(proof.ver).bind(head(h,"x-dn7-region")).fetch_optional(&s.pool).await?.ok_or_else(denied)?;
    let region_changed: bool = row.get("region_changed");
    let suspicious = region_changed || row.get::<bool, _>("repeated_failures");
    let otp: bool = row.get("otp");
    proof.skipped &=
        proof.passkey.is_some() && otp && !suspicious && !row.get::<bool, _>("protected");
    proof.suspicious = suspicious;
    proof.recent = !suspicious && !otp && proof.login.is_some();
    if suspicious {
        stepup::restrict(s, id).await?;
        s.audit(
            Some(id),
            "security.login_check",
            None,
            ip(h),
            json!({"language":locale::language(h)}),
        )
        .await?;
    }
    if otp && !proof.skipped {
        let ticket = s.ticket("second", &json!({"proof":proof}), 300).await?;
        return Ok(Json(json!({"status":"second","ticket":ticket,"otp":true})).into_response());
    }
    if suspicious {
        let email: Option<String> = row.get("email");
        // Failed attempts by themselves cannot require a credential the
        // account never enrolled. The validated primary factor, risk gate and
        // restricted step-up window still apply. A region change fails closed.
        if email.is_none() && !region_changed {
            return proof.complete(s, h).await;
        }
        if let Some(to) = email
            && s.cfg.smtp.is_some()
        {
            s.rate("login-verify", &id.to_string(), 4, 600).await?;
            let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
            let ticket = s
                .ticket(
                    "login-code",
                    &json!({"proof":proof,"code":hash(&code)}),
                    300,
                )
                .await?;
            mail::login_code(s, h, id, &to, &code).await?;
            return Ok(Json(json!({"status":"mail_check","ticket":ticket})).into_response());
        }
        if proof.login.is_some() {
            return Err(incorrect());
        }
        return Err(Error(
            StatusCode::FORBIDDEN,
            "additional_verification",
            "检测到异常登录，暂无可用的验证方式。请稍后重试或提交账号申诉。",
        ));
    }
    proof.complete(s, h).await
}
async fn pending(s: &State, h: &HeaderMap, kind: &str, ticket: &str) -> Result<(Login, Value)> {
    guest(s, h).await?;
    let data = s.lookup(kind, ticket, false).await?.ok_or_else(expired)?;
    let proof: Login = serde_json::from_value(data["proof"].clone()).map_err(|_| expired())?;
    proof.require_browser(s, h)?;
    Ok((proof, data))
}

pub(crate) async fn second(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    let ticket = field(&v, "ticket");
    let (mut proof, _) = pending(&s, &h, "second", ticket).await?;
    let id = proof.id;
    let attempts = s
        .rate("second", &id.to_string(), 8, 300)
        .await
        .map_err(|e| {
            if e.0 == StatusCode::TOO_MANY_REQUESTS {
                exhausted()
            } else {
                e
            }
        })?;
    let daily = Attempt::start(&s, id, Check::Secondary).await?;
    let mut tx = s.pool.begin().await?;
    let secret: String = sqlx::query_scalar(
        "SELECT totp FROM users WHERE id=$1 AND auth_version=$2 AND totp IS NOT NULL
        AND removed_at IS NULL AND (banned_until IS NULL OR banned_until<=now()) FOR UPDATE",
    )
    .bind(id)
    .bind(proof.ver)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(expired)?;
    let code = field(&v, "recovery_code");
    let result = if !code.is_empty() {
        if codes::consume_on(&s, &mut tx, id, proof.ver, code, ip(&h)).await? {
            Ok(())
        } else {
            Err(Error(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "恢复码不正确或已使用，请输入其他恢复码。",
            ))
        }
    } else {
        otp_on(&s, &mut tx, id, proof.ver, &secret, field(&v, "otp")).await
    };
    let factor = if code.is_empty() {
        "totp"
    } else {
        "recovery_code"
    };
    if let Err(e) = result {
        tx.rollback().await?;
        let e = match daily.finish(&s, &h, factor, Err(e)).await {
            Err(e) => e,
            Ok(()) => return Err(busy()),
        };
        if e.0 == StatusCode::UNAUTHORIZED && attempts >= 8 {
            // The account's rate window may end before this ticket expires.
            // Do not let the exhausted ticket start another window.
            s.lookup("second", ticket, true).await?;
            return Err(exhausted());
        }
        return Err(e);
    }
    daily.finish(&s, &h, factor, Ok(())).await?;
    // GETDEL arbitrates concurrent submissions. A loser rolls back its
    // counter or recovery-code update, even with two different valid codes.
    s.lookup("second", ticket, true)
        .await?
        .ok_or_else(expired)?;
    tx.commit().await?;
    proof.recent = code.is_empty() && !proof.suspicious;
    proof.complete(&s, &h).await
}
pub(crate) async fn mail_check(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let ticket = field(&v, "ticket");
    let (proof, data) = pending(&s, &h, "login-code", ticket).await?;
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM users WHERE id=$1 AND auth_version=$2 AND totp IS NULL
            AND removed_at IS NULL AND (banned_until IS NULL OR banned_until<=now()))",
    )
    .bind(proof.id)
    .bind(proof.ver)
    .fetch_one(&s.pool)
    .await?;
    if !valid {
        return Err(expired());
    }
    let attempts = s
        .rate("check-login-code", ticket, 5, 300)
        .await
        .map_err(|e| {
            if e.0 == StatusCode::TOO_MANY_REQUESTS {
                exhausted()
            } else {
                e
            }
        })?;
    let daily = Attempt::start(&s, proof.id, Check::Secondary).await?;
    let result = if equal(field(&data, "code"), &hash(field(&v, "code"))) {
        Ok(())
    } else {
        Err(Error(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "登录验证码不正确，请重新输入。",
        ))
    };
    if let Err(e) = daily.finish(&s, &h, "login_mail", result).await {
        if attempts >= 5 && e.0 == StatusCode::UNAUTHORIZED {
            s.lookup("login-code", ticket, true).await?;
            return Err(exhausted());
        }
        return Err(e);
    }
    s.lookup("login-code", ticket, true)
        .await?
        .ok_or_else(expired)?;
    proof.complete(&s, &h).await
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/setup", post(setup))
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/mail_check", post(mail_check))
        .route("/auth/second", post(second))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_resolved_login_identifiers_use_the_same_account_window() {
        let uid = Some(10102);
        let subject = failure_subject(uid, "10102");
        for alias in ["ExampleName", "user@example.invalid", "010102", "+10102"] {
            assert_eq!(failure_subject(uid, alias), subject);
        }
        assert_ne!(failure_subject(Some(10103), "ExampleName"), subject);
        assert_ne!(failure_subject(None, "10102"), subject);
        assert_eq!(
            failure_subject(None, "010102"),
            failure_subject(None, "10102")
        );
    }

    #[test]
    fn retries_slow_gradually_and_never_create_a_long_account_lockout() {
        assert_eq!(retry_interval(9), None);
        assert_eq!(retry_interval(10), Some(5));
        assert_eq!(retry_interval(12), Some(15));
        assert_eq!(retry_interval(15), Some(30));
        assert_eq!(retry_interval(i64::MAX), Some(30));
    }
}
