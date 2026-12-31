use crate::*;
use axum::{extract::State as S, routing::post};
use sqlx::Row;

mod operator;

// A separate, fixed window for system administration. Neither the user's
// account verification nor the longer appeal review unlock can authorize it.
fn binding(s: &State, h: &HeaderMap, me: &session::Viewer) -> String {
    hash(&stepup::setup_binding(s, h, me).to_string())
}

pub(super) fn require_verified(s: &State, h: &HeaderMap, me: &session::Viewer) -> Result<()> {
    if !me.system_admin || !me.totp_enabled {
        return Err(denied());
    }
    if me.admin_context.as_ref() != Some(&binding(s, h, me)) {
        return Err(Error(
            StatusCode::UNAUTHORIZED,
            "admin_verification_required",
            "请先验证管理员身份",
        ));
    }
    Ok(())
}

impl State {
    pub(super) async fn verified_admin(&self, h: &HeaderMap) -> Result<session::Viewer> {
        let me = self.admin(h).await?;
        require_verified(self, h, &me)?;
        Ok(me)
    }
}

async fn verify(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    account::fresh(&s, &h, &me, &v).await?;
    let mut tx = s.pool.begin().await?;
    s.lock_staff(&mut tx, &me).await?;
    let until: i64 = sqlx::query_scalar(
        "UPDATE sessions SET admin_until=statement_timestamp()+interval '5 minutes',admin_context=$2
         WHERE sid=$1 AND proof_epoch=$3 AND expires_at>statement_timestamp()
         RETURNING floor(extract(epoch FROM admin_until))::bigint",
    )
    .bind(&me.sid)
    .bind(binding(&s, &h, &me))
    .bind(me.window.proof_epoch)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(unauth)?;
    sqlx::query("INSERT INTO audit(user_id,action,ip) VALUES($1,'admin.verify',$2)")
        .bind(me.id)
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({"unlocked_until":until})))
}

async fn overview(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let timezone = locale::timezone(&s, &h).await?;
    if !me.system_admin {
        return operator::overview(&s, timezone).await;
    }
    let data=sqlx::query_scalar::<_,Value>(
       "SELECT jsonb_build_object(
       'users',(SELECT count(*) FROM users WHERE removed_at IS NULL),
       'apps',(SELECT count(*) FROM clients WHERE enabled AND debug_parent IS NULL),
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
       (SELECT id,action,user_id,at FROM audit WHERE action<>'login' ORDER BY at DESC,id DESC LIMIT 1) a))")
       .bind(timezone).fetch_one(&s.pool).await?;
    Ok(Json(data))
}

use axum::extract::{Path, Query};
async fn users(S(s): S<State>, h: HeaderMap, Query(p): Query<List>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let q = p.q.trim().to_ascii_lowercase();
    if q.len() > 254 {
        return Err(bad("查询过长"));
    }
    let batch = p.scroll::<pagination::NumberKey>(
        &s,
        me.id,
        if me.system_admin {
            "users"
        } else {
            "operator.users"
        },
    )?;
    let (at, id) = batch.after.unzip();
    let users=sqlx::query_as("SELECT jsonb_build_object('id',id,'nickname',nickname,'avatar',avatar,'username',username,
     'system_admin',system_admin,'operator',($7 AND dn7_operator(id)), 'email_verified',email IS NOT NULL,
     'last_login',(SELECT at FROM audit WHERE user_id=u.id AND action='login' ORDER BY at DESC LIMIT 1),
     'created_at',created_at,'pending',deleting_at IS NOT NULL,'banned',coalesce(banned_until>now(),false),
     'mfa',totp IS NOT NULL), (created_at,id)
     FROM users u WHERE removed_at IS NULL AND ($7 OR NOT dn7_protected(id))
       AND ($1='' OR id=$2 OR starts_with(lower(username),$1) OR ($7 AND lower(email)=$1) OR strpos(lower(nickname),lower($1))>0)
       AND ($5::timestamptz IS NULL OR created_at < $5 OR (created_at=$5 AND id > $6))
     ORDER BY created_at DESC,id LIMIT $4 OFFSET $3")
     .bind(&q).bind(q.parse::<i64>().unwrap_or(-1)).bind(batch.offset()).bind(batch.limit())
     .bind(at).bind(id).bind(me.system_admin).fetch_all(&s.pool).await?;
    batch.response(users)
}
async fn detail(S(s): S<State>, h: HeaderMap, Path(id): Path<i64>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let mut user=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'nickname',nickname,'username',username,'avatar',avatar,
        'system_admin',system_admin,'operator',dn7_operator(id),
        'email',CASE WHEN email IS NOT NULL THEN left(email,1)||'***@***' END,
        'last_login',(SELECT at FROM audit WHERE user_id=u.id AND action='login' ORDER BY at DESC LIMIT 1),
        'created_at',created_at,'deleting_at',deleting_at,'reason',ban_reason,'banned',coalesce(banned_until>now(),false),'until',banned_until,
        'can_unban',coalesce(banned_until>now() AND ($2 OR banned_by=$3),false),
        'mfa',totp IS NOT NULL,
        'bans',(SELECT coalesce(jsonb_agg(to_jsonb(b)),'[]') FROM
         (SELECT at,action,detail->>'reason' AS reason,detail->>'until' AS until FROM audit
          WHERE target=u.id::text AND action IN ('admin.user.ban','admin.user.unban') ORDER BY at DESC,id DESC LIMIT 30) b))
        || CASE WHEN $2 THEN jsonb_build_object('groups',
           (SELECT coalesce(jsonb_agg(jsonb_build_object('id',r.id,'name',r.name,'expires_at',m.expires_at)
             ORDER BY r.builtin DESC,(r.name='系统管理员') DESC,r.id),'[]') FROM memberships m JOIN roles r ON r.id=m.role_id
            WHERE m.user_id=u.id AND (m.expires_at IS NULL OR m.expires_at>now()))) ELSE '{}'::jsonb END
        FROM users u WHERE id=$1 AND removed_at IS NULL AND ($2 OR NOT dn7_protected(id))")
        .bind(id).bind(me.system_admin).bind(me.id).fetch_one(&s.pool).await?;
    user["sessions"] = json!(account::device_list(&s, id, None).await?);
    if !me.system_admin {
        // Do not expose sessions created after a simultaneous promotion.
        sqlx::query(
            "SELECT id FROM users WHERE id=$1 AND NOT dn7_protected(id) AND dn7_operator($2)",
        )
        .bind(id)
        .bind(me.id)
        .fetch_one(&s.pool)
        .await?;
    }
    Ok(Json(json!({"user":user})))
}
async fn audit(S(s): S<State>, h: HeaderMap, Query(p): Query<List>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    if !me.system_admin {
        return operator::audit(&s, me.id, p).await;
    }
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
    let me = s.verified_admin(&h).await?;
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
// Actor and account locks must be taken in the same order as role mutations.
// A new statement after the lock sees any just-committed change of membership.
pub(super) async fn lock_target(
    s: &State,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    me: &session::Viewer,
    id: i64,
) -> Result<sqlx::postgres::PgRow> {
    sqlx::query("SELECT id FROM users WHERE id IN ($1,$2) ORDER BY id FOR UPDATE")
        .bind(me.id)
        .bind(id)
        .fetch_all(&mut **tx)
        .await?;
    s.lock_staff(tx, me).await?;
    Ok(sqlx::query(
        "SELECT dn7_protected(id) AS protected,
            coalesce(banned_until>now(),false) AS banned,
            coalesce(banned_by=$3,false) AS mine,
            deleting_at IS NOT NULL AS deleting
        FROM users WHERE id=$1 AND removed_at IS NULL AND ($2 OR NOT dn7_protected(id))",
    )
    .bind(id)
    .bind(me.system_admin)
    .bind(me.id)
    .fetch_one(&mut **tx)
    .await?)
}

async fn avatar(
    S(s): S<State>,
    h: HeaderMap,
    Path(uid): Path<i64>,
    b: axum::body::Bytes,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let reason = percent_encoding::percent_decode_str(head(&h, "x-dn7-reason"))
        .decode_utf8()
        .map_err(|_| bad("数据格式有误"))?;
    let input = json!({"reason":reason});
    let note = required(&input, "reason", 200)?;
    account::upload_as(&s, uid, b.to_vec(), Some((&me, ip(&h), note))).await
}

async fn change(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let id = number(&v, "id")?;
    let action = field(&v, "action");
    let reason = required(&v, "reason", 200)?;
    let mut tx = s.pool.begin().await?;
    let user = lock_target(&s, &mut tx, &me, id).await?;
    let mut notes = json!({"reason":reason});
    match action {
        "rename" | "reset_nickname" => {
            if user.get::<bool, _>("deleting") {
                return Err(denied());
            }
            let nickname = if action == "reset_nickname" {
                format!("用户{id}")
            } else if me.system_admin {
                required(&v, "nickname", 40)?.to_owned()
            } else {
                return Err(denied());
            };
            sqlx::query("UPDATE users SET nickname=$2 WHERE id=$1")
                .bind(id)
                .bind(nickname)
                .execute(&mut *tx)
                .await?;
        }
        "reset_avatar" => {
            if user.get::<bool, _>("deleting") {
                return Err(denied());
            }
            sqlx::query("DELETE FROM avatars WHERE user_id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE users SET avatar=NULL WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        "ban" | "unban" | "exit" => {
            if user.get::<bool, _>("protected") {
                return Err(denied());
            }
            let mut revoke_all = true;
            if action == "ban" {
                // Never let an operator shorten or overwrite an existing restriction.
                if !me.system_admin && user.get::<bool, _>("banned") {
                    return Err(denied());
                }
                let until: Option<chrono::DateTime<chrono::Utc>> =
                    serde_json::from_value(v["until"].clone())?;
                let now = chrono::Utc::now();
                if until.is_some_and(|u| u <= now) {
                    return Err(bad("请选择未来的解封时间"));
                }
                if !me.system_admin && until.is_none_or(|u| u > now + chrono::Duration::days(30)) {
                    return Err(bad("封禁期限不能超过 30 天"));
                }
                notes["until"] = json!(until);
                sqlx::query("UPDATE users SET banned_until=coalesce($2,'9999-12-31'::timestamptz),ban_reason=$3,banned_by=$4 WHERE id=$1")
                    .bind(id).bind(until).bind(reason).bind(me.id).execute(&mut *tx).await?;
            } else if action == "unban" {
                if !me.system_admin
                    && (!user.get::<bool, _>("mine") || !user.get::<bool, _>("banned"))
                {
                    return Err(Error(
                        StatusCode::FORBIDDEN,
                        "access_denied",
                        "只能解除自己执行的封禁",
                    ));
                }
                sqlx::query(
                    "UPDATE users SET banned_until=NULL,ban_reason=NULL,banned_by=NULL WHERE id=$1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
            } else if let Some(value) = v.get("sid") {
                // Only the device's public reference is accepted here. Malformed
                // or empty references cannot silently sign out every device.
                let device: Uuid = serde_json::from_value(value.clone())?;
                sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND ref=$2 RETURNING ref")
                    .bind(id)
                    .bind(device)
                    .fetch_one(&mut *tx)
                    .await?;
                notes["device"] = json!(device);
                revoke_all = false;
            }
            if revoke_all {
                sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("DELETE FROM sessions WHERE user_id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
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
    let me = s.verified_admin(&h).await?;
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
        .route("/admin/verify", post(verify))
        .route("/admin/overview", get(overview))
        .route("/admin/users", get(users))
        .route("/admin/users/{id}", get(detail))
        .route("/admin/users/change", post(change))
        .route(
            "/admin/users/{id}/avatar",
            post(avatar).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/admin/audit", get(audit))
        .route("/admin/reveal", post(reveal))
        .route("/admin/settings", get(settings).post(update_settings))
}
