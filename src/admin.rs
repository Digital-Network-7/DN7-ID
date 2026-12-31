use crate::*;
use axum::{extract::State as S, routing::post};
use sqlx::Row;
async fn overview(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let timezone = locale::timezone(&s, &h).await?;
    let data=sqlx::query_scalar::<_,Value>(
       "SELECT jsonb_build_object(
       'users',(SELECT count(*) FROM users WHERE removed_at IS NULL),
       'apps',(SELECT count(*) FROM clients WHERE enabled),
       'sessions',(SELECT count(*) FROM sessions WHERE expires_at>now() AND last_seen>now()-CASE WHEN remembered THEN interval '7 days' ELSE interval '30 minutes' END),
       'alerts',(SELECT count(*) FROM audit WHERE action='login.failed' AND at>now()-interval '24 hours'),
       'pending',(SELECT count(*) FROM appeals WHERE state IN ('pending','disputed')),
       'failed_jobs',(SELECT count(*) FROM outbox WHERE state='failed'),
       'manual_jobs',(SELECT count(*) FROM outbox WHERE kind='account.removed' AND client_id IS NULL AND state IN ('waiting','failed')),
       'trend',(SELECT jsonb_agg(jsonb_build_object('date',d,'day',to_char(d,'MM/DD'),'count',n) ORDER BY d) FROM
       (SELECT d,(SELECT count(*) FROM audit a WHERE a.action='login'
         AND a.at >= (d::timestamp AT TIME ZONE $1)
         AND a.at < ((d+1)::timestamp AT TIME ZONE $1)) AS n
       FROM (SELECT (now() AT TIME ZONE $1)::date - i AS d FROM generate_series(0,13) i) days) AS activity),
       'recent',(SELECT coalesce(jsonb_agg(to_jsonb(a)),'[]') FROM
       (SELECT id,action,user_id,at FROM audit WHERE action<>'login' ORDER BY at DESC LIMIT 8) a))")
       .bind(timezone).fetch_one(&s.pool).await?;
    Ok(Json(data))
}

use axum::extract::{Path, Query};
async fn users(S(s): S<State>, h: HeaderMap, Query(p): Query<List>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let q = p.q.trim().to_ascii_lowercase();
    if q.len() > 254 {
        return Err(bad("查询过长"));
    }
    let batch = p.scroll::<pagination::NumberKey>(&s, me.id, "users")?;
    let (at, id) = batch.after.unzip();
    let users=sqlx::query_as("SELECT jsonb_build_object('id',id,'nickname',nickname,'avatar',avatar,'username',username,'owner',owner,
     'email_verified',email IS NOT NULL,'created_at',created_at,'pending',deleting_at IS NOT NULL,'banned',coalesce(banned_until>now(),false),
     'mfa',totp IS NOT NULL), (created_at,id)
     FROM users u WHERE removed_at IS NULL AND ($1='' OR id=$2 OR starts_with(lower(username),$1) OR lower(email)=$1 OR strpos(lower(nickname),lower($1))>0)
     AND ($5::timestamptz IS NULL OR created_at < $5 OR (created_at=$5 AND id > $6))
     ORDER BY created_at DESC,id LIMIT $4 OFFSET $3")
     .bind(&q).bind(q.parse::<i64>().unwrap_or(-1)).bind(batch.offset()).bind(batch.limit())
     .bind(at).bind(id).fetch_all(&s.pool).await?;
    batch.response(users)
}
async fn detail(S(s): S<State>, h: HeaderMap, Path(id): Path<i64>) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let mut user=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'nickname',nickname,'username',username,'avatar',avatar,'owner',owner,
        'email',CASE WHEN email IS NOT NULL THEN left(email,1)||'***@***' END,
        'created_at',created_at,'deleting_at',deleting_at,'reason',ban_reason,'banned',coalesce(banned_until>now(),false),'until',banned_until,
        'mfa',totp IS NOT NULL,
        'bans',(SELECT coalesce(jsonb_agg(to_jsonb(b)),'[]') FROM
         (SELECT at,action,detail->>'reason' AS reason,detail->>'until' AS until FROM audit
          WHERE target=u.id::text AND action IN ('admin.user.ban','admin.user.unban') ORDER BY at DESC,id DESC LIMIT 30) b),
        'groups',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',r.id,'name',r.name,'expires_at',m.expires_at)),'[]') FROM memberships m JOIN roles r ON r.id=m.role_id WHERE m.user_id=u.id AND (m.expires_at IS NULL OR m.expires_at>now())))
        FROM users u WHERE id=$1 AND removed_at IS NULL").bind(id).fetch_one(&s.pool).await?;
    user["sessions"] = json!(account::device_list(&s, id, None).await?);
    Ok(Json(json!({"user":user})))
}
async fn audit(S(s): S<State>, h: HeaderMap, Query(p): Query<List>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let batch = p.scroll::<pagination::NumberKey>(&s, me.id, "audit")?;
    let (at, id) = batch.after.unzip();
    let items=sqlx::query_as("SELECT jsonb_build_object('id',id,'user_id',user_id,'action',action,'target',target,'at',at,'detail',detail), (at,id)
       FROM audit WHERE CASE $1::text WHEN 'admin' THEN action LIKE 'admin.%' WHEN 'security' THEN action LIKE 'security.%' OR action='login.failed' OR action LIKE 'account.%' OR action LIKE 'password.%'
       WHEN 'auth' THEN action IN ('login','login.failed','register','authorization','authorization.denied','authorization.switch','grant.revoked') ELSE true END
       AND ($2='' OR strpos(action,$2)>0 OR user_id=$3 OR target=$2)
       AND ($6::timestamptz IS NULL OR (at,id) < ($6,$7))
       ORDER BY at DESC,id DESC LIMIT $5 OFFSET $4")
        .bind(&p.view).bind(&p.q).bind(p.q.parse::<i64>().unwrap_or(-1)).bind(batch.offset()).bind(batch.limit())
        .bind(at).bind(id).fetch_all(&s.pool).await?;
    batch.response(items)
}
async fn reveal(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let id = number(&v, "id")?;
    let kind = field(&v, "kind");
    let val = match kind {
        "email" => {
            sqlx::query_scalar::<_, Option<String>>("SELECT email FROM users WHERE id=$1")
                .bind(id)
                .fetch_one(&s.pool)
                .await?
        }
        "ip" => {
            sqlx::query_scalar::<_, Option<String>>("SELECT ip FROM audit WHERE id=$1")
                .bind(id)
                .fetch_one(&s.pool)
                .await?
        }
        _ => return Err(bad("信息类型无效")),
    };
    s.audit(
        Some(me.id),
        "admin.reveal",
        Some(&id.to_string()),
        ip(&h),
        json!({"kind":kind}),
    )
    .await?;
    Ok(Json(json!({"value":val})))
}
async fn avatar(
    S(s): S<State>,
    h: HeaderMap,
    Path(uid): Path<i64>,
    b: axum::body::Bytes,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let result = account::upload(&s, uid, b.to_vec()).await?;
    s.audit(
        Some(me.id),
        "admin.avatar",
        Some(&uid.to_string()),
        ip(&h),
        json!({}),
    )
    .await?;
    Ok(result)
}
async fn transfer_preview(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let preview = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object(
            'manual',m.manual AND (m.manual_expires_at IS NULL OR m.manual_expires_at>now()),
            'manual_expires_at',m.manual_expires_at,
            'apps',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',c.id,'product',c.product,
                'name',c.name,'environment',c.environment) ORDER BY c.product,c.name,c.environment),'[]')
                FROM client_roles cr JOIN clients c ON cr.client_id=c.id WHERE cr.role_id=m.role_id))
         FROM memberships m WHERE m.user_id=$1 AND m.automatic",
    )
    .bind(me.id)
    .fetch_one(&s.pool)
    .await?;
    Ok(Json(preview))
}
async fn change(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let id = number(&v, "id")?;
    let action = field(&v, "action");
    if action == "transfer" {
        account::fresh(&s, &h, &me, &v).await?;
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 AND owner FOR UPDATE")
        .bind(me.id)
        .fetch_one(&mut *tx)
        .await?;
    let user = sqlx::query(
        "SELECT id,owner,deleting_at IS NOT NULL OR coalesce(banned_until>now(),false) AS blocked,
       totp IS NOT NULL AS mfa FROM users WHERE id=$1 AND removed_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let mut notes = json!({});
    match action {
        "rename" => {
            sqlx::query("UPDATE users SET nickname=$2 WHERE id=$1")
                .bind(id)
                .bind(required(&v, "nickname", 40)?)
                .execute(&mut *tx)
                .await?;
        }
        "ban" | "unban" | "exit" => {
            if user.get::<bool, _>("owner") {
                return Err(denied());
            }
            if action == "ban" {
                let reason = required(&v, "reason", 200)?;
                let until: Option<chrono::DateTime<chrono::Utc>> =
                    serde_json::from_value(v["until"].clone())?;
                if until.is_some_and(|u| u <= chrono::Utc::now()) {
                    return Err(bad("请选择未来的解封时间"));
                }
                notes = json!({"until":until,"reason":reason});
                sqlx::query("UPDATE users SET banned_until=coalesce($2,'9999-12-31'::timestamptz),ban_reason=$3 WHERE id=$1").bind(id).bind(until).bind(reason).execute(&mut *tx).await?;
            } else if action == "unban" {
                sqlx::query("UPDATE users SET banned_until=NULL,ban_reason=NULL WHERE id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE user_id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        "transfer" => {
            if id == me.id
                || user.get::<bool, _>("blocked")
                || !user.get::<bool, _>("mfa")
                || !flag(&v, "confirm")
            {
                return Err(conflict(
                    "接任者须为已开启二次验证的正常账号，请再次确认移交",
                ));
            }
            sqlx::query(
                "UPDATE users SET owner=false,auth_version=auth_version+1 WHERE id=$1 AND owner",
            )
            .bind(me.id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE users SET owner=true,auth_version=auth_version+1 WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE user_id IN ($1,$2)")
                .bind(id)
                .bind(me.id)
                .execute(&mut *tx)
                .await?;
        }
        _ => return Err(bad("操作无法执行")),
    }
    sqlx::query("INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,$2,$3,$4,$5)")
        .bind(me.id)
        .bind(format!("admin.user.{action}"))
        .bind(id.to_string())
        .bind(ip(&h))
        .bind(notes)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok())
}
async fn settings(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let values = sqlx::query_scalar::<_, Value>("SELECT settings FROM platform")
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(
        json!({"issuer":s.cfg.issuer,"settings":values,"version":s.cfg.contract,"email":s.cfg.smtp.is_some(),
       "blocklist":s.cfg.deny.len(),"environment":if s.cfg.local{"development"}else{"production"}}),
    ))
}
async fn update_settings(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let reserved: Vec<String> = serde_json::from_value(v["reserved"].clone())?;
    let threshold = v["challenge_after"].as_i64().unwrap_or(3);
    if reserved.len() > 500
        || reserved.iter().any(|n| n.len() > 20 || !n.is_ascii())
        || !(1..=5).contains(&threshold)
    {
        return Err(bad("请检查保留名和验证阈值"));
    }
    let settings = json!({"reserved":reserved.iter().map(|n|n.to_ascii_lowercase()).collect::<Vec<_>>(),"challenge_after":threshold});
    sqlx::query("UPDATE platform SET settings=$1")
        .bind(settings)
        .execute(&s.pool)
        .await?;
    s.audit(Some(me.id), "admin.settings", None, ip(&h), json!({}))
        .await?;
    Ok(ok())
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/admin/overview", get(overview))
        .route("/admin/users", get(users))
        .route("/admin/users/{id}", get(detail))
        .route("/admin/users/transfer", get(transfer_preview))
        .route("/admin/users/change", post(change))
        .route(
            "/admin/users/{id}/avatar",
            post(avatar).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/admin/audit", get(audit))
        .route("/admin/reveal", post(reveal))
        .route("/admin/settings", get(settings).post(update_settings))
}
