use crate::session::Viewer;
use crate::*;
use axum::{
    extract::{Path, State as S},
    routing::post,
};
use sqlx::Row;

pub async fn fresh(s: &State, h: &HeaderMap, me: &Viewer, v: &Value) -> Result<()> {
    s.rate("sensitive", &me.id.to_string(), 20, 300).await?;
    let attempt =
        protection::window::Attempt::start(s, me.id, protection::window::Check::Sensitive).await?;
    let result = credentials(s, me, v, true, me.totp_enabled || me.system_admin).await;
    attempt.finish(s, h, "sensitive", result).await
}

pub(super) async fn credentials(
    s: &State,
    me: &Viewer,
    v: &Value,
    password_required: bool,
    otp_required: bool,
) -> Result<()> {
    if !password_required && !otp_required {
        return Err(invalid_ticket());
    }
    let row=sqlx::query("SELECT password_hash,totp FROM users WHERE id=$1 AND auth_version=$2 AND removed_at IS NULL")
        .bind(me.id).bind(me.auth_version).fetch_optional(&s.pool).await?.ok_or_else(unauth)?;
    if password_required {
        let password = row.get::<String, _>("password_hash");
        s.verify_password(field(v, "password"), Some(&password))
            .await
            .map_err(|e| {
                if e.1 == "invalid_credentials" {
                    Error(e.0, e.1, "请检查当前密码后重试。")
                } else {
                    e
                }
            })?;
    }
    if otp_required {
        let secret = row.get::<Option<String>, _>("totp").ok_or_else(incorrect)?;
        auth::check_otp(s, me.id, me.auth_version, &secret, field(v, "otp")).await?;
    }
    Ok(())
}
async fn username(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let username = auth::username(&v)?;
    stepup::require(&s, &h, &me, &v, stepup::Action::Username, username).await?;
    if me.username == username {
        return Ok(ok());
    }
    let mut tx = s.pool.begin().await?;
    security::lock_account(&mut tx, &me).await?;
    let old=sqlx::query_scalar::<_,String>("SELECT username FROM users WHERE id=$1 AND (renamed_at IS NULL OR renamed_at<=now()-interval '30 days') AND auth_version=$2 FOR UPDATE")
          .bind(me.id).bind(me.auth_version).fetch_optional(&mut *tx).await?.ok_or_else(||conflict("每 30 天只能修改一次用户名"))?;
    if !old.eq_ignore_ascii_case(username) {
        history::remember(&s, &mut tx, me.id, "username", &old.to_ascii_lowercase()).await?;
        auth::claim_name(&mut tx, username, me.id).await?;
        sqlx::query("UPDATE names SET expires_at=now()+interval '90 days' WHERE normalized=lower($1) AND user_id=$2")
           .bind(&old).bind(me.id).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE users SET username=$1,renamed_at=now() WHERE id=$2")
        .bind(username)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    s.audit(Some(me.id), "profile.username", None, ip(&h), json!({}))
        .await?;
    Ok(ok())
}

pub async fn save_profile(s: &State, me: &Viewer, h: &HeaderMap, v: &Value) -> Result<Json<Value>> {
    s.rate("profile", &me.id.to_string(), 30, 60).await?;
    let name = required(v, "nickname", 40)?;
    sqlx::query("UPDATE users SET nickname=$1 WHERE id=$2 AND removed_at IS NULL")
        .bind(name)
        .bind(me.id)
        .execute(&s.pool)
        .await?;
    s.audit(Some(me.id), "profile.nickname", None, ip(h), json!({}))
        .await?;
    Ok(ok())
}
async fn profile(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    save_profile(&s, &me, &h, &v).await
}
pub async fn change_password(
    s: &State,
    id: i64,
    version: i64,
    ph: &str,
    h: &HeaderMap,
    viewer: Option<&Viewer>,
) -> Result<()> {
    let mut tx = s.pool.begin().await?;
    if let Some(me) = viewer {
        security::lock_account(&mut tx, me).await?;
    } else {
        // Mail reset has its own single-use authorization, without a session.
        appeals::ensure_clear(&mut tx, id).await?;
    }
    history::retire(s, &mut tx, id, version).await?;
    let changed=sqlx::query("UPDATE users SET password_hash=$1,auth_version=auth_version+1 WHERE id=$2 AND auth_version=$3 AND removed_at IS NULL AND deleting_at IS NULL")
        .bind(ph).bind(id).bind(version).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(invalid_ticket());
    }
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO audit(user_id,action,ip,detail) VALUES($1,'password.changed',$2,$3)")
        .bind(id)
        .bind(ip(h))
        .bind(json!({"language":locale::language(h)}))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
async fn password(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let next = field(&v, "new_password");
    if next != field(&v, "confirm") || next == field(&v, "password") {
        return Err(bad("请确认两次新密码相同，且与旧密码不同"));
    }
    stepup::require(&s, &h, &me, &v, stepup::Action::Password, "").await?;
    // A Passkey-approved change has no current password in the form.
    if v.get("verification").is_some() {
        let current: String =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1 AND auth_version=$2")
                .bind(me.id)
                .bind(me.auth_version)
                .fetch_optional(&s.pool)
                .await?
                .ok_or_else(invalid_ticket)?;
        match s.verify_password(next, Some(&current)).await {
            Ok(()) => return Err(bad("请确认两次新密码相同，且与旧密码不同")),
            Err(e) if e.1 == "invalid_credentials" => {}
            Err(e) => return Err(e),
        }
    }
    let p = s.password_hash(next, &me.username, None).await?;
    change_password(&s, me.id, me.auth_version, &p, &h, Some(&me)).await?;
    Ok(ok())
}
async fn delete(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    if me.system_admin || me.operator {
        return Err(conflict("请先解除管理员身份"));
    }
    if !flag(&v, "confirm") {
        return Err(bad("请确认注销影响"));
    }
    stepup::require(&s, &h, &me, &v, stepup::Action::Delete, "").await?;
    let mut tx = s.pool.begin().await?;
    security::lock_account(&mut tx, &me).await?;
    let n=sqlx::query("UPDATE users SET deleting_at=now(),auth_version=auth_version+1 WHERE id=$1 AND NOT dn7_protected(id) AND auth_version=$2 AND deleting_at IS NULL")
        .bind(me.id).bind(me.auth_version).execute(&mut *tx).await?;
    if n.rows_affected() != 1 {
        return Err(denied());
    }
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO audit(user_id,action,ip) VALUES($1,'account.pending',$2)")
        .bind(me.id)
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok())
}

// Only the account holder sees IP, region and public device reference.
// A restarted Redis may have forgotten an otherwise unexpired database row.
pub(crate) async fn device_list(s: &State, uid: i64, current: Option<&str>) -> Result<Vec<Value>> {
    let rows=sqlx::query_as::<_,(String,Value)>(
        "SELECT sid, jsonb_build_object('id',ref,'device',device,'os',os,'browser',browser,'last_seen',last_seen)
            || CASE WHEN $2::text IS NULL THEN '{}'::jsonb ELSE
                jsonb_build_object('ip',ip,'region',region,'current',sid=$2) END
        FROM sessions WHERE user_id=$1 AND expires_at>now()
        AND last_seen>now()-CASE WHEN remembered THEN interval '7 days' ELSE interval '30 minutes' END
        ORDER BY last_seen DESC")
        .bind(uid).bind(current).fetch_all(&s.pool).await?;
    if rows.is_empty() {
        return Ok(vec![]);
    }
    let keys = rows
        .iter()
        .map(|(sid, _)| s.key("active", sid))
        .collect::<Vec<_>>();
    // Batch the presence check across the active browser sessions.
    let online: Vec<Option<i64>> = redis::cmd("MGET")
        .arg(&keys)
        .query_async(&mut s.redis.clone())
        .await?;
    Ok(rows
        .into_iter()
        .zip(online)
        .filter_map(|((_, item), live)| (live == Some(uid)).then_some(item))
        .collect())
}
async fn devices(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let data = device_list(&s, me.id, Some(&me.sid)).await?;
    Ok(Json(json!({"items":data})))
}
#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct HistoryFilter {
    q: String,
    page: u32,
    view: String,
    labels: String,
    cursor: String,
}

async fn history(
    S(s): S<State>,
    h: HeaderMap,
    axum::extract::Query(p): axum::extract::Query<HistoryFilter>,
) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let query = p.q.trim();
    let labels: Vec<_> = p
        .labels
        .split(',')
        .filter(|s| !s.is_empty())
        .take(41)
        .collect();
    if labels.len() > 40 || p.labels.len() > 1600 {
        return Err(bad("请选择有效的安全记录视图"));
    }
    if query.chars().count() > 64 || query.chars().any(char::is_control) {
        return Err(bad("搜索内容最多 64 个字符，不能包含控制字符"));
    }
    let size = match p.view.as_str() {
        "" => 30,
        "recent" => 3,
        _ => return Err(bad("请选择有效的安全记录视图")),
    };
    let batch = pagination::Scroll::<pagination::NumberKey>::new(
        &s,
        p.page,
        size,
        &p.cursor,
        (me.id, "history", &p.view, query, &labels),
    )?;
    let (at, id) = batch.after.unzip();
    let items = sqlx::query_as(include_str!("sql/account_history.sql"))
        .bind(me.id)
        .bind(query)
        .bind(batch.limit())
        .bind(batch.offset())
        .bind(labels)
        .bind(at)
        .bind(id)
        .fetch_all(&s.pool)
        .await?;
    batch.response(items)
}
pub(crate) async fn clear_authorizations(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: i64,
) -> Result<()> {
    // Session deletion cascades to every access token and app binding.
    // Retain site identifiers for account continuity after recovery.
    sqlx::query(
        "UPDATE grants g SET revoked_at=now(),changed_at=now(),revision=revision+1,
             approved='{}',decided='{}' FROM clients c WHERE g.client_id=c.id
             AND c.app_type='authorized' AND g.user_id=$1 AND g.revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
async fn exit(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let target = required(&v, "target", 40)?;
    let incident = target == "compromised";
    if incident {
        if !flag(&v, "confirm") {
            return Err(bad("请确认账号被盗并退出全部设备"));
        }
        stepup::require(&s, &h, &me, &v, stepup::Action::Compromised, "").await?;
    }
    let mut tx = s.pool.begin().await?;
    if incident {
        // Serialize destructive cleanup against recovery and a concurrent credential change.
        security::lock_account(&mut tx, &me).await?;
    }
    match target {
        "all" | "compromised" => {
            sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE id=$1")
                .bind(me.id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE user_id=$1")
                .bind(me.id)
                .execute(&mut *tx)
                .await?;
        }
        "others" => {
            sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND sid<>$2")
                .bind(me.id)
                .bind(&me.sid)
                .execute(&mut *tx)
                .await?;
        }
        item => {
            let id = Uuid::parse_str(item).map_err(|_| bad("设备无效"))?;
            sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND ref=$2")
                .bind(me.id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
    }
    if incident {
        sqlx::query("DELETE FROM passkeys WHERE user_id=$1")
            .bind(me.id)
            .execute(&mut *tx)
            .await?;
        history::clear_secrets(&mut tx, me.id).await?;
        clear_authorizations(&mut tx, me.id).await?;
    }
    let action = if incident {
        "security.compromised"
    } else {
        "session.exit"
    };
    sqlx::query("INSERT INTO audit(user_id,action,target,ip) VALUES($1,$2,$3,$4)")
        .bind(me.id)
        .bind(action)
        .bind(target)
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok())
}
async fn grants(
    S(s): S<State>,
    h: HeaderMap,
    axum::extract::Query(p): axum::extract::Query<List>,
) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    if !matches!(p.view.as_str(), "" | "internal" | "authorized") {
        return Err(bad("请选择关联应用类型"));
    }
    let items = sqlx::query_scalar::<_, Value>(
        "WITH linked AS (
            SELECT coalesce(c.debug_parent,c.id) AS app, min(g.since) AS since,
                max(g.changed_at) AS updated,
                bool_or(c.debug_parent IS NULL OR (c.enabled AND c.debug_until>now())) AS usable
            FROM grants g JOIN clients c ON c.id=g.client_id
            WHERE g.user_id=$1 AND g.revoked_at IS NULL AND ($3='' OR c.app_type=$3)
            GROUP BY coalesce(c.debug_parent,c.id)
            ORDER BY updated DESC,app LIMIT 31 OFFSET $2
        )
        SELECT jsonb_build_object('id',c.id,'name',c.name,'product',c.product,
            'app_type',c.app_type,'description',c.description,'home',c.home,
            'approved',coalesce(g.approved,'{}'::text[]),'required_scopes',c.required_scopes,
            'since',l.since,'active',c.enabled AND l.usable)
        FROM linked l JOIN clients c ON c.id=l.app
        LEFT JOIN grants g ON g.client_id=c.id AND g.user_id=$1 AND g.revoked_at IS NULL
        ORDER BY l.updated DESC,l.app",
    )
    .bind(me.id)
    .bind(p.offset())
    .bind(&p.view)
    .fetch_all(&s.pool)
    .await?;
    Ok(page(items, &p))
}
async fn revoke(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let scope = required(&v, "scope", 24)?;
    let client = required(&v, "client_id", 90)?;
    if !matches!(scope, "profile" | "email" | "registered" | "all") {
        return Err(bad("请选择要撤销的授权"));
    }
    let mut tx = s.pool.begin().await?;
    let (mode,required,approved)=sqlx::query_as::<_,(String,Vec<String>,Vec<String>)>(
      "SELECT c.app_type,c.required_scopes,g.approved FROM clients c JOIN grants g ON g.client_id=c.id
         WHERE c.id=$1 AND g.user_id=$2 AND g.revoked_at IS NULL FOR SHARE OF c FOR UPDATE OF g")
        .bind(client).bind(me.id).fetch_optional(&mut *tx).await?.ok_or_else(denied)?;
    if mode != "authorized" {
        return Err(denied());
    }
    if scope == "all" {
        if !flag(&v, "confirm") {
            return Err(bad("请确认撤销此应用在所有设备上的授权"));
        }
        sqlx::query("UPDATE grants SET approved='{}',decided='{}',revoked_at=now(),changed_at=now(),revision=revision+1
             WHERE client_id=$1 AND user_id=$2")
            .bind(client).bind(me.id).execute(&mut *tx).await?;
        sqlx::query(
            "DELETE FROM app_sessions a USING sessions se
             WHERE a.sid=se.sid AND a.client_id=$1 AND se.user_id=$2",
        )
        .bind(client)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM access_tokens t USING sessions se
             WHERE t.sid=se.sid AND t.client_id=$1 AND se.user_id=$2",
        )
        .bind(client)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    } else {
        if required.iter().any(|s| s == scope) {
            return Err(conflict("这是应用必需资料，请选择撤销整个应用的授权"));
        }
        if !approved.iter().any(|s| s == scope) {
            return Err(conflict("未授权此项资料"));
        }
        // Keeping decided records the refusal on subsequent sign-ins.
        sqlx::query("UPDATE grants SET approved=array_remove(approved,$3),changed_at=now(),revision=revision+1
            WHERE client_id=$1 AND user_id=$2")
            .bind(client).bind(me.id).bind(scope).execute(&mut *tx).await?;
        sqlx::query("UPDATE access_tokens t SET scopes=array_remove(t.scopes,$3)
             FROM sessions se WHERE t.client_id=$1 AND t.sid=se.sid AND se.user_id=$2 AND $3=ANY(t.scopes)")
            .bind(client).bind(me.id).bind(scope).execute(&mut *tx).await?;
    }
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'grant.revoked',$2,$3,$4)",
    )
    .bind(me.id)
    .bind(client)
    .bind(ip(&h))
    .bind(json!({"scope":scope}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}
async fn avatar(S(s): S<State>, Path(id): Path<Uuid>) -> Result<Response> {
    let data = sqlx::query_scalar::<_, Vec<u8>>("SELECT image FROM avatars WHERE ref=$1")
        .bind(id)
        .fetch_one(&s.pool)
        .await?;
    Ok(([("content-type", "image/webp")], data).into_response())
}
pub async fn upload(s: &State, id: i64, data: Vec<u8>) -> Result<Json<Value>> {
    upload_as(s, id, data, None).await
}

pub(super) async fn upload_as(
    s: &State,
    id: i64,
    data: Vec<u8>,
    actor: Option<(&Viewer, &str, &str)>,
) -> Result<Json<Value>> {
    use image::{ImageFormat, ImageReader, Limits};
    use std::io::Cursor;
    s.rate("avatar", &id.to_string(), 12, 600).await?;
    if data.len() > 2 * 1024 * 1024 {
        return Err(bad("头像最大 2 MB"));
    }
    let path = if data.is_empty() {
        None
    } else {
        let _permit = s
            .media_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| slow())?;
        let buf = tokio::task::spawn_blocking(move || {
            let mut reader = ImageReader::new(Cursor::new(data))
                .with_guessed_format()
                .ok()?;
            if !matches!(
                reader.format(),
                Some(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP)
            ) {
                return None;
            }
            let mut limits = Limits::default();
            limits.max_image_width = Some(4096);
            limits.max_image_height = Some(4096);
            limits.max_alloc = Some(64 * 1024 * 1024);
            reader.limits(limits);
            let avatar = reader.decode().ok()?.resize_to_fill(
                256,
                256,
                image::imageops::FilterType::Triangle,
            );
            let mut buf = Cursor::new(Vec::new());
            avatar.write_to(&mut buf, ImageFormat::WebP).ok()?;
            Some(buf.into_inner())
        })
        .await
        .map_err(|_| busy())?
        .ok_or_else(|| bad("请使用有效的 PNG、JPEG 或 WebP 图片，边长不超过 4096"))?;
        Some(buf)
    };
    let mut tx = s.pool.begin().await?;
    if let Some((me, address, reason)) = actor {
        if !me.system_admin {
            return Err(denied());
        }
        let target = admin::lock_target(s, &mut tx, me, id).await?;
        if target.get::<bool, _>("deleting") {
            return Err(denied());
        }
        sqlx::query(
            "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.avatar',$2,$3,$4)",
        )
        .bind(me.id)
        .bind(id.to_string())
        .bind(address)
        .bind(json!({"reason":reason}))
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("SELECT id FROM users WHERE id=$1 AND removed_at IS NULL AND deleting_at IS NULL FOR UPDATE").bind(id).fetch_one(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM avatars WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let avatar = if let Some(buf) = path {
        let key = Uuid::new_v4();
        sqlx::query("INSERT INTO avatars(user_id,ref,image) VALUES($1,$2,$3)")
            .bind(id)
            .bind(key)
            .bind(buf)
            .execute(&mut *tx)
            .await?;
        Some(format!("{}/api/v1/avatars/{key}", s.cfg.issuer))
    } else {
        None
    };
    sqlx::query("UPDATE users SET avatar=$1 WHERE id=$2")
        .bind(&avatar)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({"avatar":avatar})))
}
async fn upload_self(S(s): S<State>, h: HeaderMap, b: axum::body::Bytes) -> Result<Json<Value>> {
    upload(&s, s.viewer(&h).await?.id, b.to_vec()).await
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/account/profile", post(profile))
        .route("/account/username", post(username))
        .route("/account/password", post(password))
        .route("/account/delete", post(delete))
        .route("/account/devices", get(devices))
        .route("/account/exit", post(exit))
        .route("/account/history", get(history))
        .route("/account/grants", get(grants))
        .route("/account/revoke", post(revoke))
        .route(
            "/account/avatar",
            post(upload_self).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/avatars/{id}", get(avatar))
}
