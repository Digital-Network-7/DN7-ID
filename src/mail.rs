pub(crate) use crate::locale::email::Template;
use crate::*;
use axum::{extract::State as S, routing::post};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    transport::smtp::authentication::Credentials,
};
use rand::Rng;
pub(crate) mod budget;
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
        "邮件服务尚未配置，请联系系统管理员。",
    )
}
pub(crate) async fn login_code(
    s: &State,
    h: &HeaderMap,
    uid: i64,
    to: &str,
    code: &str,
) -> Result<()> {
    localized(
        &s.pool,
        s,
        uid,
        to,
        locale::language(h),
        Template::LoginCode(code),
    )
    .await
}
pub(crate) async fn localized<'e>(
    db: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
    s: &State,
    uid: i64,
    to: &str,
    language: &str,
    template: Template<'_>,
) -> Result<()> {
    queue_localized(db, s, uid, to, language, template, Uuid::new_v4()).await
}

async fn queue_localized<'e>(
    db: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
    s: &State,
    uid: i64,
    to: &str,
    language: &str,
    template: Template<'_>,
    id: Uuid,
) -> Result<()> {
    if s.cfg.smtp.is_none() {
        return Err(unavailable());
    }
    // Interactive requests receive immediate feedback. The delivery worker
    // checks all envelopes, including automatic alerts and legacy queue rows.
    if matches!(
        template,
        Template::Signup(_)
            | Template::Contact(_)
            | Template::LoginCode(_)
            | Template::Bind(_)
            | Template::Change(_)
            | Template::Reset(_)
    ) {
        budget::Class::from_template(template)
            .recipient(s, to, id)
            .await?;
    }
    let sealed = s.seal(
        &format!("mail:{id}"),
        &serde_json::to_vec(&envelope(to, language, template))?,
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
pub(crate) enum AddressPurpose<'a> {
    Signup { interactive: bool },
    Appeal { login: &'a str },
}

pub(crate) async fn proof_mail(
    s: &State,
    h: &HeaderMap,
    email: &str,
    purpose: AddressPurpose<'_>,
) -> Result<String> {
    let (kind, login, interactive) = match purpose {
        AddressPurpose::Signup { interactive } => ("signup", "", interactive),
        AddressPurpose::Appeal { login } => ("appeal-contact", login, false),
    };
    if s.cfg.smtp.is_none() {
        return Err(unavailable());
    }
    s.rate("verify-address", email, 5, 1800).await?;
    s.rate("verify-mail-source", ip(h), 12, 1800).await?;
    let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
    let language = locale::language(h);
    let token = s
        .ticket(
            kind,
            &json!({"bind":risk::binding(s,h)?,"email":email,"login":login,"interactive":interactive,"code":hash(&code),"language":language}),
            300,
        )
        .await?;
    let template = if kind == "signup" {
        Template::Signup(&code)
    } else {
        Template::Contact(&code)
    };
    localized(&s.pool, s, 0, email, language, template).await?;
    Ok(token)
}
fn mail_expired() -> Error {
    bad("本次邮箱验证已失效，请重新获取验证码。")
}

fn mail_code_error(changing: bool, attempts: i64, status: StatusCode) -> Error {
    if attempts >= 5 {
        return Error(
            status,
            "verification_limit",
            "验证码尝试次数已用完，请重新获取验证码。",
        );
    }
    Error(
        status,
        if status == StatusCode::UNAUTHORIZED {
            "invalid_credentials"
        } else {
            "invalid_request"
        },
        if changing {
            "原邮箱或新邮箱的验证码不正确，请核对后重试。"
        } else {
            "邮箱验证码不正确，请重新输入。"
        },
    )
}

pub(crate) async fn verify_mail(s: &State, h: &HeaderMap, kind: &str, v: &Value) -> Result<Value> {
    let token = required(v, "email_ticket", 64)?;
    let proof = s
        .lookup(kind, token, false)
        .await?
        .ok_or_else(mail_expired)?;
    if field(&proof, "bind") != risk::binding(s, h)? {
        return Err(mail_expired());
    }
    let attempts = s.rate("mail-proof-attempts", token, 5, 300).await?;
    if !equal(field(&proof, "code"), &hash(field(v, "email_code"))) {
        return Err(mail_code_error(false, attempts, StatusCode::BAD_REQUEST));
    }
    s.lookup(kind, token, true).await?.ok_or_else(mail_expired)
}
// Keep the readable fallback in the encrypted envelope for older workers.
// Build the larger HTML part only when sending, never in the request transaction.
pub(crate) fn envelope(to: &str, language: &str, template: Template<'_>) -> Value {
    let (subject, body) = template.render(language);
    json!({"to":to,"subject":subject,"body":body,"language":language,"template":template})
}

pub(crate) fn compose(from: &str, data: &Value) -> anyhow::Result<Message> {
    use serde::Deserialize;

    // Older queued envelopes only have a plain-text body.
    let html = Template::deserialize(&data["template"])
        .ok()
        .map(|template| template.html(field(data, "language")));
    compose_message(from, data, html)
}

pub(crate) fn compose_message(
    from: &str,
    data: &Value,
    html: Option<String>,
) -> anyhow::Result<Message> {
    use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart, header::ContentType};

    let mut sender = from.parse::<Mailbox>()?;
    sender.name = Some("DN7-ID Security Center".into());
    let builder = Message::builder()
        .from(sender)
        .to(field(data, "to").parse()?)
        .subject(field(data, "subject"));
    let plain = SinglePart::plain(field(data, "body").to_owned());
    let Some(html) = html else {
        return Ok(builder.singlepart(plain)?);
    };
    // Related resources belong to the HTML alternative only. No remote image fetch.
    let logo = Attachment::new_inline(locale::email::LOGO_CID.into()).body(
        include_bytes!("../web/public/icon-192.png").to_vec(),
        ContentType::parse("image/png")?,
    );
    let rich = MultiPart::related()
        .singlepart(SinglePart::html(html))
        .singlepart(logo);
    Ok(builder.multipart(MultiPart::alternative().singlepart(plain).multipart(rich))?)
}

pub async fn send(
    s: &State,
    id: Uuid,
    uid: i64,
    kind: &str,
    payload: &str,
    language: Option<&str>,
) -> anyhow::Result<bool> {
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
            return Ok(true);
        };
        let url = format!("{}/account/security", s.cfg.issuer);
        envelope(
            &email,
            language.unwrap_or("zh-CN"),
            Template::Notice {
                action: payload,
                url: &url,
            },
        )
    };
    use serde::Deserialize;
    let class = if kind == "notice" {
        budget::Class::Security
    } else {
        Template::deserialize(&data["template"])
            .map(budget::Class::from_template)
            .unwrap_or(budget::Class::Code)
    };
    if let Err(e) = class.delivery(s, field(&data, "to"), id).await {
        if e.0 == StatusCode::TOO_MANY_REQUESTS {
            return Ok(false);
        }
        anyhow::bail!("mail capacity unavailable");
    }
    let message = compose(&cfg.from, &data)?;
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
    Ok(true)
}

pub async fn start_email(
    s: &State,
    h: &HeaderMap,
    me: &session::Viewer,
    to: &str,
) -> Result<Value> {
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
    let ticket=s.ticket("email",&json!({"binding":stepup::setup_binding(s,h,me),"to":to,"code":hash(&code),"old":hash(&old)}),600).await?;
    let mut tx = s.pool.begin().await?;
    let language = locale::language(h);
    let mut notices = vec![(to.as_str(), Template::Bind(&code), Uuid::new_v4())];
    if let Some(addr) = me.email.as_deref() {
        notices.push((addr, Template::Change(&old), Uuid::new_v4()));
    }
    for &(address, template, id) in &notices {
        if let Err(err) = queue_localized(&mut *tx, s, me.id, address, language, template, id).await
        {
            tx.rollback().await?;
            // Release only the IDs of this confirmed rollback. Neither a
            // commit timeout nor a worker retry is evidence of non-delivery.
            for &(address, template, id) in &notices {
                budget::Class::from_template(template)
                    .release_recipient(s, address, id)
                    .await?;
            }
            return Err(err);
        }
    }
    tx.commit().await?;
    Ok(json!({"ticket":ticket,"old_required":me.email.is_some()}))
}
async fn email_start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    stepup::require(&s, &h, &me, &v, stepup::Action::Email, field(&v, "email")).await?;
    Ok(Json(start_email(&s, &h, &me, field(&v, "email")).await?))
}
async fn email_finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let t = required(&v, "ticket", 90)?;
    let data = s
        .lookup("email", t, false)
        .await?
        .ok_or_else(mail_expired)?;
    if data["binding"] != stepup::setup_binding(&s, &h, &me) {
        return Err(mail_expired());
    }
    let attempts = s.rate("email-attempt", t, 5, 600).await?;
    let matches_new = equal(field(&data, "code"), &hash(field(&v, "code")));
    let matches_old = equal(field(&data, "old"), &hash(field(&v, "old_code")));
    if !(matches_new & matches_old) {
        return Err(mail_code_error(
            me.email.is_some(),
            attempts,
            StatusCode::UNAUTHORIZED,
        ));
    }
    s.lookup("email", t, true).await?.ok_or_else(mail_expired)?;
    let mut tx = s.pool.begin().await?;
    security::lock_account(&mut tx, &me).await?;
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
    h: &HeaderMap,
) -> Result<()> {
    let row=sqlx::query("SELECT id,auth_version,email,last_language AS language FROM users WHERE removed_at IS NULL AND deleting_at IS NULL AND (id=$1 OR (NOT $3 AND (lower(username)=lower($2) OR lower(email)=lower($2)))) FOR UPDATE")
        .bind(login.parse::<i64>().unwrap_or(-1)).bind(login).bind(admin).fetch_optional(&mut *db).await?;
    if !admin {
        let subject =
            auth::failure_subject(row.as_ref().map(|r| r.get("id")), &login.to_lowercase());
        // A visible account-level limit would link aliases and reveal whether
        // they exist. Suppress delivery while keeping the same public response.
        match s.rate("forgot-login", &subject, 4, 1800).await {
            Err(e) if e.0 == StatusCode::TOO_MANY_REQUESTS => return Ok(()),
            result => result?,
        };
    }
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
    let language = r
        .get::<Option<&str>, _>("language")
        .unwrap_or_else(|| if admin { "en" } else { locale::language(h) });
    localized(db, s, id, to, language, Template::Reset(&url)).await
}
async fn forgot(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let login = required(&v, "login", 254)?;
    s.rate("forgot", ip(&h), 10, 600).await?;
    risk::check(&s, &h, &v, "forgot").await?;
    if s.cfg.smtp.is_some() {
        let mut tx = s.pool.begin().await?;
        match request_reset(&s, &mut tx, login, false, &h).await {
            Err(e) if e.0 == StatusCode::TOO_MANY_REQUESTS => (),
            other => other?,
        }
        tx.commit().await?;
    }
    Ok(Json(json!({"ok":true,"mail":s.cfg.smtp.is_some()})))
}
fn reset_expired() -> Error {
    bad("密码重置链接已失效，请重新申请。")
}
async fn reset_account(s: &State, t: &str) -> Result<(Value, i64, i64, String)> {
    let data = s
        .lookup("recover", t, false)
        .await?
        .ok_or_else(reset_expired)?;
    let id = number(&data, "id")?;
    let ver = number(&data, "version")?;
    let username=sqlx::query_scalar::<_,String>("SELECT username FROM users WHERE id=$1 AND auth_version=$2 AND removed_at IS NULL AND deleting_at IS NULL")
        .bind(id).bind(ver).fetch_optional(&s.pool).await?.ok_or_else(reset_expired)?;
    Ok((data, id, ver, username))
}

// A hint helps password managers update the right account. Only a valid
// reset link sent to an already verified address may identify that account.
async fn reset_context(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    s.rate("reset-context", ip(&h), 20, 600).await?;
    let (data, _, _, username) = reset_account(&s, required(&v, "ticket", 90)?).await?;
    if data["contact"].is_string() {
        return Ok(Json(json!({})));
    }
    Ok(Json(json!({"username": username})))
}
async fn reset(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    s.rate("reset", ip(&h), 20, 600).await?;
    let t = required(&v, "ticket", 90)?;
    let (data, id, ver, username) = reset_account(&s, t).await?;
    let ph = s
        .password_hash(auth::password(&v)?, &username, Some(network(&h)))
        .await?;
    s.lookup("recover", t, true)
        .await?
        .ok_or_else(reset_expired)?;
    if data["contact"].is_string() {
        appeals::recover(&s, &h, &data, t, &ph).await?;
        return Ok(Json(json!({"ok":true,"recovered":true})));
    }
    account::change_password(&s, id, ver, &ph, &h, None).await?;
    Ok(ok())
}
async fn admin_reset(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let id = number(&v, "id")?;
    let reason = required(&v, "reason", 200)?;
    let mut tx = s.pool.begin().await?;
    admin::lock_target(&s, &mut tx, &me, id).await?;
    if s.cfg.smtp.is_none() {
        return Err(unavailable());
    }
    s.rate("admin-reset", &id.to_string(), 3, 600).await?;
    request_reset(&s, &mut tx, &id.to_string(), true, &h).await?;
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.reset',$2,$3,$4)",
    )
    .bind(me.id)
    .bind(id.to_string())
    .bind(ip(&h))
    .bind(json!({"reason":reason}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/forgot", post(forgot))
        .route("/auth/reset/context", post(reset_context))
        .route("/auth/reset", post(reset))
        .route("/account/email/start", post(email_start))
        .route("/account/email/finish", post(email_finish))
        .route("/admin/reset", post(admin_reset))
}
