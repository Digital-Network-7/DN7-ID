//! Decisions are bound to a live administrator session, not to the workstation.
use super::*;
use chrono::Utc;

async fn expires(s: &State, me: &session::Viewer) -> Result<Option<i64>> {
    let Some(p) = s.lookup("appeal-review", &me.sid, false).await? else {
        return Ok(None);
    };
    let expiry = p["until"].as_i64().unwrap_or(0);
    Ok((p["version"] == me.auth_version && expiry > Utc::now().timestamp()).then_some(expiry))
}
pub(super) async fn unlock(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    account::fresh(&s, &h, &me, &v).await?;
    let until = Utc::now().timestamp() + 3600;
    s.put(
        "appeal-review",
        &me.sid,
        &json!({"version":me.auth_version,"until":until}),
        3600,
    )
    .await?;
    s.audit(Some(me.id), "admin.appeal.unlock", None, ip(&h), json!({}))
        .await?;
    Ok(Json(json!({"unlocked_until":until})))
}
pub(super) async fn list(
    S(s): S<State>,
    h: HeaderMap,
    Query(p): Query<List>,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let rows=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'login',login,'user_id',user_id,
         'state',state,'created_at',created_at,'handled_at',handled_at,'due',due,'score',score,'possible',possible,
         'competition',(SELECT count(*) FROM appeals b WHERE b.user_id=a.user_id AND b.handled_at IS NULL AND b.state<>'scheduled'))
      FROM appeals a WHERE (CASE $1 WHEN 'all' THEN true WHEN 'history' THEN handled_at IS NOT NULL
      ELSE handled_at IS NULL AND state<>'scheduled' END)
      AND ($2='' OR lower(login)=lower($2) OR user_id::text=$2 OR id::text=$2)
      ORDER BY (state='disputed') DESC,(state='pending') DESC,created_at DESC,id DESC LIMIT 31 OFFSET $3")
      .bind(&p.view).bind(p.q.trim()).bind(p.offset()).fetch_all(&s.pool).await?;
    let mut result = page(rows, &p);
    result.0["unlocked_until"] = json!(expires(&s, &me).await?);
    Ok(result)
}
pub(super) async fn view(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let id = case_id(&v)?;
    let mut data = sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(a)-'link_tag'-'revision' FROM appeals a WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&s.pool)
    .await?;
    let others = sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(a)-'link_tag'-'revision' FROM appeals a WHERE user_id=$1 AND id<>$2
        AND handled_at IS NULL AND state<>'scheduled' ORDER BY created_at DESC LIMIT 20",
    )
    .bind(data["user_id"].as_i64())
    .bind(id)
    .fetch_all(&s.pool)
    .await?;
    let compared = others.iter().map(|v| &v["id"]).collect::<Vec<_>>();
    s.audit(
        Some(me.id),
        "admin.appeal.view",
        Some(&id.to_string()),
        ip(&h),
        json!({"compared":compared}),
    )
    .await?;
    data["others"] = json!(others);
    data["unlocked_until"] = json!(expires(&s, &me).await?);
    Ok(Json(data))
}

async fn approval(
    s: &State,
    tx: &mut Tx<'_>,
    v: &Value,
    id: Uuid,
    uid: i64,
    me: i64,
) -> Result<()> {
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM users u JOIN appeals a ON lower(u.email)=lower(a.contact)
         WHERE a.id=$1 AND u.id<>$2)",
    )
    .bind(id)
    .bind(uid)
    .fetch_one(&mut **tx)
    .await?;
    if blocked {
        return Err(conflict("联系邮箱已被其他账号使用，不能恢复"));
    }
    let competing: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM appeals WHERE user_id=$1
       AND ((id<>$2 AND state IN ('pending','waiting','ready')) OR state='disputed'))",
    )
    .bind(uid)
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    if competing {
        return Err(conflict("有其他待审申请或异议，请先对比资料并处理争议"));
    }
    let current: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
        .bind(uid)
        .fetch_one(&mut **tx)
        .await?;
    if !flag(v, "verified") {
        return Err(bad("同意前请确认已核实该用户的申诉资料"));
    }
    sqlx::query("UPDATE appeals SET state='waiting',handled_by=$2,approved_at=now(),due=now()+interval '24 hours',
       link_tag=NULL,last_sent=NULL WHERE id=$1").bind(id).bind(me).execute(&mut **tx).await?;
    if let Some(to) = current {
        let token = s
            .ticket("appeal-objection", &json!({"id":id,"user":uid}), 48 * 3600)
            .await?;
        let body = format!(
            "您的账号有一份申诉已通过初审。24 小时后我们将发送恢复链接。如非本人操作，请立即在账号安全页提出异议，或打开以下链接确认异议。\n\n{}/appeal#object={token}\n\n请勿转发此链接。",
            s.cfg.issuer
        );
        mail::queue_on(&mut **tx, s, uid, &to, "DN7 ID 账号申诉通知", &body).await?;
    }
    Ok(())
}
pub(super) async fn decide(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    if expires(&s, &me).await?.is_none() {
        return Err(Error(
            StatusCode::FORBIDDEN,
            "review_locked",
            "请先验证管理员身份",
        ));
    }
    let id = case_id(&v)?;
    let action = field(&v, "decision");
    let mut tx = s.pool.begin().await?;
    let (uid, revision): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT user_id,revision FROM appeals WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let valid = lock_user(&mut tx, uid, revision).await?;
    let row = sqlx::query(
        "SELECT state,contact,verified_contact,proof IS NOT NULL AND possible>0
       AND score*100>=possible*60 AS passed FROM appeals WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let state: &str = row.get("state");
    let contact: &str = row.get("contact");
    let verified: bool = row.get("verified_contact");
    if !matches!(
        state,
        "pending" | "supplement" | "disputed" | "waiting" | "ready"
    ) {
        return Err(conflict("该申诉已处理或正在自动处理"));
    }
    if action != "deny" && (!valid || !verified) {
        return Err(conflict("账号状态已变化或原申诉未核验，请拒绝并重新申请"));
    }
    match action {
        "deny" => {
            sqlx::query("UPDATE appeals SET state='denied',handled_by=$2,handled_at=now(),due=NULL,link_tag=NULL WHERE id=$1")
                .bind(id).bind(me.id).execute(&mut *tx).await?;
            if verified {
                recovery::denial(&s, &mut tx, contact, id).await?;
            }
        }
        "supplement" if matches!(state, "pending" | "disputed") => {
            sqlx::query("UPDATE appeals SET state='supplement',handled_by=$2,due=now()+interval '72 hours',link_tag=NULL
                WHERE id=$1").bind(id).bind(me.id).execute(&mut *tx).await?;
            supplement_mail(&s, &mut tx, id, contact).await?;
        }
        "approve" if state == "pending" && row.get::<bool, _>("passed") => {
            approval(&s, &mut tx, &v, id, uid.ok_or_else(denied)?, me.id).await?;
        }
        "approve" | "supplement" => {
            return Err(conflict("请核验归属证明及申诉状态，暂时无法进行该操作"));
        }
        _ => return Err(bad("请选择审核结果")),
    }
    sqlx::query("INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.appeal.decide',$2,$3,$4)")
      .bind(me.id).bind(id.to_string()).bind(ip(&h)).bind(json!({"decision":action,"user":uid}))
      .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(ok())
}

pub(super) async fn object(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    s.rate("appeal-object", ip(&h), 20, 600).await?;
    if !flag(&v, "confirm") {
        return Err(bad("请确认该申诉不是本人发起"));
    }
    let ticket = field(&v, "ticket");
    let (id, uid) = if ticket.is_empty() {
        let me = s.viewer(&h).await?;
        (case_id(&v)?, me.id)
    } else {
        let data = s.take("appeal-objection", ticket).await?;
        (case_id(&data)?, number(&data, "user")?)
    };
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
    let result = sqlx::query(
        "UPDATE appeals SET state='disputed',disputed_at=now(),due=NULL,link_tag=NULL
        WHERE id=$1 AND user_id=$2 AND state IN ('waiting','ready')",
    )
    .bind(id)
    .bind(uid)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(invalid_ticket());
    }
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip) VALUES($1,'security.appeal_objected',$2,$3)",
    )
    .bind(uid)
    .bind(id.to_string())
    .bind(ip(&h))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}
