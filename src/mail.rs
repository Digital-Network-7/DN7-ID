use crate::*;
use axum::{extract::State as S, routing::post};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    transport::smtp::authentication::Credentials,
};
use rand::Rng;
use sqlx::Row;

pub fn valid_mail(addr: &str) -> Result<String> {
    let email = addr.trim().to_ascii_lowercase();
    if email.len() > 254 || !email.is_ascii() || email.parse::<lettre::Address>().is_err() {
        return Err(bad("请填写有效邮箱"));
    }
    Ok(email)
}
pub fn unavailable() -> Error {
    Error(
        StatusCode::SERVICE_UNAVAILABLE,
        "mail_unavailable",
        "暂未配置邮件服务，请联系站主管理员",
    )
}
pub async fn queue(s: &State, uid: i64, to: &str, title: &str, message: &str) -> Result<()> {
    queue_on(&s.pool, s, uid, to, title, message).await
}
pub(crate) async fn queue_on<'e>(
    db: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
    s: &State,
    uid: i64,
    to: &str,
    title: &str,
    message: &str,
) -> Result<()> {
    if s.cfg.smtp.is_none() {
        return Err(unavailable());
    }
    let id = Uuid::new_v4();
    let sealed = s.seal(
        &format!("mail:{id}"),
        &serde_json::to_vec(&json!({"to":to,"subject":title,"body":message}))?,
    )?;
    sqlx::query(
        "INSERT INTO outbox(id,user_id,kind,payload) VALUES($1,NULLIF($2::bigint,0),'mail',$3)",
    )
    .bind(id)
    .bind(uid)
    .bind(sealed)
    .execute(db)
    .await?;
    Ok(())
}
// Registration and contact-email checks have no verified user yet.
pub(crate) async fn proof_mail(
    s: &State,
    h: &HeaderMap,
    kind: &str,
    email: &str,
    login: &str,
) -> Result<String> {
    if s.cfg.smtp.is_none() {
        return Err(unavailable());
    }
    s.rate("verify-address", email, 5, 1800).await?;
    s.rate("verify-mail-source", ip(h), 12, 1800).await?;
    let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
    let token = s
        .ticket(
            kind,
            &json!({"bind":risk::binding(s,h)?,"email":email,"login":login,"code":hash(&code)}),
            300,
        )
        .await?;
    let title = if kind == "signup" {
        "DN7 ID 注册验证"
    } else {
        "DN7 ID 申诉邮箱验证"
    };
    queue_on(
        &s.pool,
        s,
        0,
        email,
        title,
        &format!("验证码 {code}，5 分钟内有效。请勿将验证码转交他人。"),
    )
    .await?;
    Ok(token)
}
pub(crate) async fn verify_mail(s: &State, h: &HeaderMap, kind: &str, v: &Value) -> Result<Value> {
    let token = required(v, "email_ticket", 64)?;
    s.rate("mail-proof-attempts", token, 5, 300).await?;
    let proof = s
        .lookup(kind, token, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    if field(&proof, "bind") != risk::binding(s, h)?
        || !equal(field(&proof, "code"), &hash(field(v, "email_code")))
    {
        return Err(bad("邮箱验证码无效或已过期"));
    }
    s.take(kind, token).await
}
pub async fn send(s: &State, id: Uuid, uid: i64, kind: &str, payload: &str) -> anyhow::Result<()> {
    let cfg = s
        .cfg
        .smtp
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("mail disabled"))?;
    let data: Value = if kind == "mail" {
        serde_json::from_slice(
            &s.open(&format!("mail:{id}"), payload)
                .map_err(|_| anyhow::anyhow!("invalid envelope"))?,
        )?
    } else {
        let Some(email) = sqlx::query_scalar::<_, String>(
            "SELECT email FROM users WHERE id=$1 AND email IS NOT NULL",
        )
        .bind(uid)
        .fetch_optional(&s.pool)
        .await?
        else {
            return Ok(());
        };
        let action = match payload {
            "login" => "账号完成登录",
            "login.failed" => "发生未成功的登录尝试",
            "security.login_check" => "本次异常登录需要额外验证，如非本人操作，请立即修改密码",
            "security.compromised" => {
                "已收到账号被盗报告，所有设备均已退出。请从可信设备重置密码并核对验证方式"
            }
            "password.changed" => "密码已更新",
            "email.changed" => "绑定邮箱已更新",
            "account.pending" => "账号已申请注销",
            "account.restored" => "已撤销注销申请",
            "security.code_used" => "已使用一枚一次性恢复码",
            "security.codes_changed" => "已重新生成恢复码，原有恢复码已失效",
            "security.recovered" => "账号已完成安全恢复",
            _ => "二次验证方式已变更",
        };
        json!({"to":email,"subject":"DN7 ID 账号安全通知","body":format!("{action}。若非本人操作，请前往 {}/account/security 查看设备并保护账号。",s.cfg.issuer)})
    };
    let message = Message::builder()
        .from(cfg.from.parse()?)
        .to(field(&data, "to").parse()?)
        .subject(field(&data, "subject"))
        .body(field(&data, "body").to_string())?;
    let transport = if cfg.port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)?
    }
    .port(cfg.port)
    .credentials(Credentials::new(cfg.user.clone(), cfg.password.clone()))
    .timeout(Some(Duration::from_secs(12)))
    .build();
    transport.send(message).await?;
    Ok(())
}

pub async fn start_email(s: &State, me: &session::Viewer, to: &str) -> Result<Value> {
    let to = valid_mail(to)?;
    s.rate("mail-start", &me.id.to_string(), 5, 600).await?;
    s.rate("mail-recipient", &to, 5, 1800).await?;
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users WHERE lower(email)=$1)")
        .bind(&to)
        .fetch_one(&s.pool)
        .await?
    {
        return Err(conflict("该邮箱无法使用"));
    }
    let digits = || format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
    let code = digits();
    let old = if me.email.is_some() {
        digits()
    } else {
        String::new()
    };
    let ticket=s.ticket("email",&json!({"id":me.id,"version":me.auth_version,"sid":me.sid,"to":to,"code":hash(&code),"old":hash(&old)}),600).await?;
    let mut tx = s.pool.begin().await?;
    queue_on(
        &mut *tx,
        s,
        me.id,
        &to,
        "DN7 ID 邮箱验证",
        &format!("绑定邮箱的验证码为 {code}，10 分钟内有效。请勿转发。"),
    )
    .await?;
    if let Some(addr) = &me.email {
        queue_on(
            &mut *tx,
            s,
            me.id,
            addr,
            "DN7 ID 更换邮箱验证",
            &format!("更换邮箱的原邮箱验证码为 {old}，10 分钟内有效。若非本人操作，请保护账号。"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(json!({"ticket":ticket,"old_required":me.email.is_some()}))
}
async fn email_start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    account::fresh(&s, &h, &me, &v).await?;
    Ok(Json(start_email(&s, &me, field(&v, "email")).await?))
}
async fn email_finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let t = required(&v, "ticket", 90)?;
    s.rate("email-attempt", t, 5, 600).await?;
    let data = s
        .lookup("email", t, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    if field(&data, "sid") != me.sid
        || number(&data, "version")? != me.auth_version
        || !equal(field(&data, "code"), &hash(field(&v, "code")))
        || !equal(field(&data, "old"), &hash(field(&v, "old_code")))
    {
        return Err(incorrect());
    }
    s.take("email", t).await?;
    let mut tx = s.pool.begin().await?;
    appeals::ensure_clear(&mut tx, me.id).await?;
    sqlx::query("UPDATE users SET email=$2,auth_version=auth_version+1 WHERE id=$1 AND auth_version=$3 RETURNING id")
       .bind(me.id).bind(field(&data,"to")).bind(me.auth_version).fetch_one(&mut *tx).await?;
    if let Some(old) = me.email.as_deref() {
        history::remember(&s, &mut tx, me.id, "email", old).await?;
    }
    tx.commit().await?;
    s.audit(Some(me.id), "email.changed", None, ip(&h), json!({}))
        .await?;
    Ok(ok())
}

async fn request_reset(
    s: &State,
    db: &mut sqlx::PgConnection,
    login: &str,
    admin: bool,
) -> Result<()> {
    let row=sqlx::query("SELECT id,auth_version,email FROM users WHERE removed_at IS NULL AND deleting_at IS NULL AND (id=$1 OR lower(username)=lower($2) OR lower(email)=lower($2)) FOR UPDATE")
        .bind(login.parse::<i64>().unwrap_or(-1)).bind(login).fetch_optional(&mut *db).await?;
    let Some(r) = row else {
        if admin {
            return Err(bad("目标账号不存在"));
        }
        return Ok(());
    };
    let id: i64 = r.get("id");
    let verified: Option<String> = r.get("email");
    let Some(to) = verified.as_deref() else {
        if admin {
            return Err(bad("该账号没有可用的已验证邮箱"));
        }
        return Ok(());
    };
    let ticket = s
        .ticket(
            "recover",
            &json!({"id":id,"version":r.get::<i64,_>("auth_version")}),
            900,
        )
        .await?;
    let url = format!("{}/reset#ticket={ticket}", s.cfg.issuer);
    queue_on(
        db,
        s,
        id,
        to,
        "DN7 ID 重置密码",
        &format!(
            "请在 15 分钟内打开以下一次性链接重置密码。\n\n{url}\n\n若非本人操作，请忽略此邮件。"
        ),
    )
    .await
}
async fn forgot(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let login = required(&v, "login", 254)?;
    s.rate("forgot", ip(&h), 10, 600).await?;
    risk::check(&s, &h, &v, "forgot").await?;
    s.rate("forgot-login", &login.to_ascii_lowercase(), 4, 1800)
        .await?;
    if s.cfg.smtp.is_some() {
        let mut tx = s.pool.begin().await?;
        request_reset(&s, &mut tx, login, false).await?;
        tx.commit().await?;
    }
    Ok(Json(json!({"ok":true,"mail":s.cfg.smtp.is_some()})))
}
async fn reset(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    s.rate("reset", ip(&h), 20, 600).await?;
    let t = required(&v, "ticket", 90)?;
    let data = s
        .lookup("recover", t, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    let id = number(&data, "id")?;
    let ver = number(&data, "version")?;
    let username=sqlx::query_scalar::<_,String>("SELECT username FROM users WHERE id=$1 AND auth_version=$2 AND removed_at IS NULL AND deleting_at IS NULL")
        .bind(id).bind(ver).fetch_optional(&s.pool).await?.ok_or_else(invalid_ticket)?;
    let ph = s.password_hash(auth::password(&v)?, &username).await?;
    s.take("recover", t).await?;
    if data["contact"].is_string() {
        appeals::recover(&s, &h, &data, t, &ph).await?;
        return Ok(Json(json!({"ok":true,"recovered":true})));
    }
    account::change_password(&s, id, ver, &ph, ip(&h)).await?;
    Ok(ok())
}
async fn admin_reset(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let id = number(&v, "id")?;
    if s.cfg.smtp.is_none() {
        return Err(unavailable());
    }
    s.rate("admin-reset", &id.to_string(), 3, 600).await?;
    let mut tx = s.pool.begin().await?;
    request_reset(&s, &mut tx, &id.to_string(), true).await?;
    sqlx::query("INSERT INTO audit(user_id,action,target,ip) VALUES($1,'admin.reset',$2,$3)")
        .bind(me.id)
        .bind(id.to_string())
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok())
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/forgot", post(forgot))
        .route("/auth/reset", post(reset))
        .route("/account/email/start", post(email_start))
        .route("/account/email/finish", post(email_finish))
        .route("/admin/reset", post(admin_reset))
}
