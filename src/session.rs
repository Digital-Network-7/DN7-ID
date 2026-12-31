use crate::*;
use axum::{extract::State as S, http::header, routing::post};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Row;

#[derive(Clone, sqlx::FromRow, Serialize)]
pub struct Viewer {
    pub id: i64,
    pub username: String,
    pub nickname: String,
    pub system_admin: bool,
    pub operator: bool,
    pub operator_until: Option<DateTime<Utc>>,
    pub email: Option<String>,
    #[serde(skip)]
    pub last_language: Option<String>,
    pub avatar: Option<String>,
    pub totp_enabled: bool,
    pub passkeys: i64,
    pub created_at: DateTime<Utc>,
    #[serde(skip)]
    pub authenticated_at: DateTime<Utc>,
    pub renamed_at: Option<DateTime<Utc>>,
    pub device: String,
    pub remembered: bool,
    pub current: Uuid,
    #[serde(skip)]
    pub sid: String,
    #[serde(skip)]
    pub auth_version: i64,
    #[serde(skip)]
    pub(crate) admin_context: Option<String>,
    #[serde(skip)]
    #[sqlx(flatten)]
    pub(crate) window: stepup::Window,
}
pub fn cookie<'a>(s: &State, h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let key = if s.cfg.local {
        format!("dn7_{name}")
    } else {
        format!("__Host-dn7_{name}")
    };
    head(h, "cookie")
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find_map(|(k, v)| {
            (k == key
                && (24..=96).contains(&v.len())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
            .then_some(v)
        })
}
pub(crate) fn set_cookie(s: &State, h: &mut HeaderMap, name: &str, value: &str, lifetime: i64) {
    let (prefix, secure) = if s.cfg.local {
        ("", "")
    } else {
        ("__Host-", "; Secure")
    };
    let contents = format!(
        "{prefix}dn7_{name}={value}; Path=/; Max-Age={lifetime}; HttpOnly; SameSite=Lax{secure}"
    );
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str(&contents).expect("generated cookie value"),
    );
}

pub fn device_info(h: &HeaderMap) -> (&'static str, &'static str, &'static str) {
    let ua = head(h, "user-agent");
    let os = if ua.contains("Android") {
        "Android"
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        "iOS / iPadOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac") {
        "macOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        "未知系统"
    };
    let browser = if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("Firefox") || ua.contains("FxiOS") {
        "Firefox"
    } else if ua.contains("Chrome") || ua.contains("CriOS") {
        "Chrome"
    } else if ua.contains("Safari") {
        "Safari"
    } else {
        "其他浏览器"
    };
    (rules::device(ua), os, browser)
}

impl State {
    pub(crate) async fn session_by_hash(&self, sid: &str) -> Result<Viewer> {
        let mut cache = self.redis.clone();
        let exists = cache.exists::<_, bool>(self.key("active", sid));
        let user=sqlx::query_as::<_,Viewer>(
            "SELECT u.id,u.username,u.nickname,u.system_admin,op.user_id IS NOT NULL AS operator,op.expires_at AS operator_until,u.email,u.avatar,u.totp IS NOT NULL AS totp_enabled,
             (SELECT count(*) FROM passkeys k WHERE k.user_id=u.id) AS passkeys,u.created_at,u.renamed_at,
             u.last_language,s.device,s.remembered,s.ref AS current,s.sid,u.auth_version,
             s.authenticated_at,s.proof_epoch,s.proof_context,s.proof_restricted,
             CASE WHEN s.admin_until>now() THEN s.admin_context END AS admin_context,
             coalesce(s.verified_at>now()-interval '15 minutes',false) AS verified,
             coalesce(s.strong_at>now()-interval '15 minutes',false) AS strong
             FROM sessions s JOIN users u ON u.id=s.user_id
             LEFT JOIN memberships op ON op.user_id=u.id AND op.role_id=(
               SELECT id FROM roles WHERE builtin AND name='DN7-ID 管理员')
               AND (op.expires_at IS NULL OR op.expires_at>now())
             WHERE s.sid=$1 AND s.expires_at>now()
             AND NOT (s.passkey_skipped AND (u.system_admin OR op.user_id IS NOT NULL))
             AND s.last_seen > now()-CASE WHEN s.remembered THEN interval '7 days' ELSE interval '30 minutes' END
             AND u.removed_at IS NULL AND u.deleting_at IS NULL AND (u.banned_until IS NULL OR u.banned_until<=now())"
        ).bind(sid).fetch_optional(&self.pool);
        let (live, viewer) = tokio::join!(exists, user);
        if !live? {
            return Err(unauth());
        }
        viewer?.ok_or_else(unauth)
    }
    pub(crate) async fn viewer(&self, h: &HeaderMap) -> Result<Viewer> {
        let raw = cookie(self, h, "session").ok_or_else(unauth)?;
        let me = self.session_by_hash(&hash(raw)).await?;
        locale::remember_device(self, h, &me).await?;
        Ok(me)
    }
    pub(crate) async fn admin(&self, h: &HeaderMap) -> Result<Viewer> {
        let who = self.viewer(h).await?;
        if !who.system_admin || !who.totp_enabled {
            return Err(denied());
        }
        Ok(who)
    }
    pub(crate) async fn staff(&self, h: &HeaderMap) -> Result<Viewer> {
        let me = self.viewer(h).await?;
        if !me.totp_enabled || !(me.system_admin || me.operator) {
            return Err(denied());
        }
        Ok(me)
    }

    // All changes to a built-in grant take a conflicting lock on this user.
    // Check under a new snapshot after waiting for an in-flight change.
    pub(crate) async fn lock_staff(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        me: &Viewer,
    ) -> Result<()> {
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE")
            .bind(me.id)
            .fetch_one(&mut **tx)
            .await?;
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM users u JOIN sessions s ON s.user_id=u.id
            WHERE u.id=$1 AND u.system_admin=$2 AND s.sid=$3 AND u.auth_version=$4 AND u.totp IS NOT NULL
            AND s.proof_epoch=$5 AND NOT s.passkey_skipped
            AND (u.system_admin OR EXISTS(SELECT FROM memberships m JOIN roles r ON r.id=m.role_id
                  WHERE m.user_id=u.id AND r.builtin AND r.name='DN7-ID 管理员'
                    AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())))
            AND u.deleting_at IS NULL AND u.removed_at IS NULL
            AND (u.banned_until IS NULL OR u.banned_until<=statement_timestamp()) AND s.expires_at>statement_timestamp())",
        )
        .bind(me.id)
        .bind(me.system_admin)
        .bind(&me.sid)
        .bind(me.auth_version)
        .bind(me.window.proof_epoch)
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(denied());
        }
        Ok(())
    }
    pub(crate) async fn touch(&self, sid: &str) -> Result<()> {
        let updated=sqlx::query("UPDATE sessions SET last_seen=now() WHERE sid=$1 AND expires_at>now() AND last_seen>now()-CASE WHEN remembered THEN interval '7 days' ELSE interval '30 minutes' END")
            .bind(sid).execute(&self.pool).await?;
        if updated.rows_affected() != 1 {
            return Err(unauth());
        }
        Ok(())
    }
    pub(crate) async fn close_session(&self, sid: &str, why: &str) -> Result<()> {
        sqlx::query(
            "WITH removed AS (DELETE FROM sessions WHERE sid=$1 RETURNING user_id,ref)
           INSERT INTO audit(user_id,action,target) SELECT user_id,$2,ref::text FROM removed",
        )
        .bind(sid)
        .bind(why)
        .execute(&self.pool)
        .await?;
        self.redis
            .clone()
            .del::<_, ()>(self.key("active", sid))
            .await?;
        Ok(())
    }
}
pub(crate) fn login_detail(h: &HeaderMap, mut detail: Value) -> Value {
    if h.contains_key("x-dn7-direct") {
        detail["origin"] = json!(head(h, "x-dn7-login-origin"));
    }
    detail
}

pub(crate) async fn remembered_name(s: &State, h: &HeaderMap) -> Result<Option<String>> {
    let mut hint = None;
    if let Some(k) = cookie(s, h, "hint")
        && let Some(id) = s.lookup("hint", k, false).await?.and_then(|v| v.as_i64())
    {
        hint = sqlx::query_scalar::<_, String>(
            "SELECT username FROM users WHERE id=$1 AND removed_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&s.pool)
        .await?;
    }
    Ok(hint)
}
async fn status(S(s): S<State>, h: HeaderMap) -> Result<Response> {
    let who = match s.viewer(&h).await {
        Ok(v) => Some(v),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => None,
        Err(e) => return Err(e),
    };
    let hint = if who.is_none() {
        remembered_name(&s, &h).await?
    } else {
        None
    };
    let forced = if who.is_none()
        && let Some(raw) = cookie(&s, &h, "session")
    {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM revoked_sessions WHERE sid=$1 AND expires_at>now())",
        )
        .bind(hash(raw))
        .fetch_one(&s.pool)
        .await?
    } else {
        false
    };
    let first = who.is_none()
        && sqlx::query_scalar::<_, bool>("SELECT registrations=0 FROM platform")
            .fetch_one(&s.pool)
            .await?;
    let appeal = if let Some(user) = &who {
        sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'state',state,'due',due)
            FROM appeals WHERE user_id=$1 AND state IN ('waiting','ready','disputed') ORDER BY created_at DESC LIMIT 1")
            .bind(user.id).fetch_optional(&s.pool).await?
    } else {
        None
    };
    let response = Json(
        json!({"user":who,"appeal":appeal,"forced":forced,"setup_required":first,"hint":hint,"version":s.cfg.contract,"mail":s.cfg.smtp.is_some()}),
    ).into_response();
    Ok(response)
}
async fn activity(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let v = s.viewer(&h).await?;
    s.touch(&v.sid).await?;
    Ok(ok())
}
async fn logout(S(s): S<State>, h: HeaderMap) -> Result<Response> {
    if let Some(raw) = cookie(&s, &h, "session") {
        let sid = hash(raw);
        s.close_session(&sid, "logout").await?;
    }
    let mut r = ok().into_response();
    set_cookie(&s, r.headers_mut(), "session", "", 0);
    Ok(r)
}
// Device categories are labels. Independent browsers keep independent sessions.
pub async fn issue(s: &State, h: &HeaderMap, proof: auth::Login) -> Result<Response> {
    issue_with_registration(s, h, proof, "", None).await
}
pub async fn issue_registration(
    s: &State,
    h: &HeaderMap,
    id: i64,
    remember: bool,
    email: &str,
    backup: Option<Vec<String>>,
) -> Result<Response> {
    let proof = auth::Login {
        id,
        ver: 1,
        remember,
        bind: String::new(),
        login: None,
        passkey: None,
        skipped: false,
        recent: false,
        suspicious: false,
    };
    issue_with_registration(s, h, proof, email, backup).await
}
async fn issue_with_registration(
    s: &State,
    h: &HeaderMap,
    proof: auth::Login,
    email: &str,
    backup: Option<Vec<String>>,
) -> Result<Response> {
    // Passkey sessions use the long lifetime even after a second step.
    // Persist the username suggestion only with explicit consent.
    let (id, version, remember) = (
        proof.id,
        proof.ver,
        proof.remember || proof.passkey.is_some(),
    );
    let (device, os, browser) = device_info(h);
    let mut tx = s.pool.begin().await?;
    let previous_device = risk::device(s, h).map(|dev| history::digest(s, id, "device", &dev));
    let row=sqlx::query("SELECT auth_version,banned_until>now() AS banned,deleting_at,dn7_protected(id) AS protected,totp IS NOT NULL AS mfa,
        created_at<=now()-interval '1 day' AND EXISTS(SELECT 1 FROM account_history WHERE user_id=$1 AND kind='device' AND value=$2 AND at>now()-interval '90 days') AS returning_device
        FROM users WHERE id=$1 AND removed_at IS NULL FOR UPDATE")
        .bind(id).bind(previous_device).fetch_optional(&mut *tx).await?.ok_or_else(incorrect)?;
    if row.get::<i64, _>("auth_version") != version
        || row.get::<Option<bool>, _>("banned") == Some(true)
    {
        return Err(denied());
    }
    if row.get::<bool, _>("protected") && (!row.get::<bool, _>("mfa") || proof.skipped) {
        return Err(denied());
    }
    if let Some(key) = proof.passkey {
        let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM passkeys WHERE user_id=$1 AND id=$2 AND (NOT $3 OR skip_second))")
            .bind(id).bind(key).bind(proof.skipped).fetch_one(&mut *tx).await?;
        if !valid {
            return Err(invalid_ticket());
        }
    }
    if let Some(start) = row.get::<Option<DateTime<Utc>>, _>("deleting_at") {
        if Utc::now() >= start + chrono::Duration::days(15) {
            return Err(denied());
        }
        if h.contains_key("x-dn7-direct") {
            return Ok(Json(json!({"status":"official_required"})).into_response());
        }
        let t = s.ticket("restore", &json!(proof), 300).await?;
        return Ok(Json(json!({"status":"restore","ticket":t,"since":start})).into_response());
    }
    let raw = opaque();
    let sid = hash(&raw);
    let ttl = if remember { 2592000_i64 } else { 43200_i64 };
    sqlx::query("INSERT INTO sessions(sid,user_id,device,remembered,ip,os,browser,expires_at,region,passkey_id,passkey_skipped,
       proof_context,verified_at,strong_at,proof_restricted)
       VALUES($1,$2,$3,$4,$5,$6,$7,now()+$8::bigint*interval '1 second',$9,$10,$11,
       $12,CASE WHEN $13 THEN now() END,CASE WHEN $13 THEN now() END,$14)")
       .bind(&sid).bind(id).bind(device).bind(remember).bind(ip(h)).bind(os).bind(browser).bind(ttl).bind(head(h,"x-dn7-region"))
       .bind(proof.passkey).bind(proof.skipped)
       .bind(stepup::context(s,h,version)).bind(proof.recent && !proof.skipped && !proof.suspicious).bind(proof.suspicious).execute(&mut *tx).await?;
    history::login(s, h, &mut tx, id).await?;
    locale::remember_login(&mut tx, h, id).await?;
    sqlx::query("INSERT INTO audit(user_id,action,ip,detail,target) VALUES($1,'login',$2,$3,$4)")
        .bind(id)
        .bind(ip(h))
        .bind(login_detail(
            h,
            json!({"device":device,"browser":browser,"os":os}),
        ))
        .bind(h.get("x-dn7-app").and_then(|v| v.to_str().ok()))
        .execute(&mut *tx)
        .await?;
    s.redis
        .clone()
        .set_ex::<_, _, ()>(s.key("active", &sid), id, ttl as u64)
        .await?;
    tx.commit().await?;
    if !proof.suspicious && row.get::<bool, _>("returning_device") {
        s.remember_login_priority(h).await;
    }
    let mut response = if let Some(flow) = h.get("x-dn7-direct") {
        // Require the browser to present the new host-only cookie on the next
        // request. The continuation is useless without that exact session.
        let resume = s
            .ticket(
                "direct-resume",
                &json!({"flow":flow.to_str().map_err(|_|denied())?,"sid":sid}),
                60,
            )
            .await?;
        Json(json!({"status":"signed_in","resume":resume})).into_response()
    } else {
        let me = s.session_by_hash(&sid).await?;
        let pending = if email.is_empty() {
            None
        } else {
            mail::start_email(s, h, &me, email).await.ok()
        };
        Json(json!({"status":"ok","user":me,"codes":backup,"verify_email":pending,"email_pending":!email.is_empty()&&pending.is_none()})).into_response()
    };
    set_cookie(s, response.headers_mut(), "session", &raw, ttl);
    if let Some(key) = cookie(s, h, "watch") {
        s.put("browser-login", &hash(key), &json!(true), 43200)
            .await?;
        set_cookie(s, response.headers_mut(), "watch", "", 0);
    }
    if let Some(k) = cookie(s, h, "hint") {
        s.redis.clone().del::<_, ()>(s.key("hint", k)).await?;
    }
    if proof.remember {
        let hint = s.ticket("hint", &json!(id), 2592000).await?;
        set_cookie(s, response.headers_mut(), "hint", &hint, 2592000);
    } else {
        set_cookie(s, response.headers_mut(), "hint", "", 0);
    }
    Ok(response)
}
async fn finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    crate::auth::guest(&s, &h).await?;
    let t = s.take("restore", field(&v, "ticket")).await?;
    let mut proof: auth::Login = serde_json::from_value(t).map_err(|_| invalid_ticket())?;
    proof.recent = false;
    proof.require_browser(&s, &h)?;
    let (id, ver) = (proof.id, proof.ver);
    {
        let r=sqlx::query("UPDATE users SET deleting_at=NULL WHERE id=$1 AND auth_version=$2 AND deleting_at>now()-interval '15 days' AND removed_at IS NULL")
            .bind(id).bind(ver).execute(&s.pool).await?;
        if r.rows_affected() != 1 {
            return Err(invalid_ticket());
        }
        s.audit(
            Some(id),
            "account.restored",
            None,
            ip(&h),
            json!({"language":locale::language(&h)}),
        )
        .await?;
    }
    issue(&s, &h, proof).await
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/session", get(status))
        .route("/session/activity", post(activity))
        .route("/auth/logout", post(logout))
        .route("/auth/restore", post(finish))
}
