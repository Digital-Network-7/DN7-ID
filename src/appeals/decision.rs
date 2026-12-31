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
    let me = s.staff(&h).await?;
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
    let me = s.staff(&h).await?;
    let batch = p.scroll::<pagination::AppealKey>(&s, me.id, "appeals")?;
    let after = batch.after;
    let rows=sqlx::query_as("SELECT jsonb_build_object('id',id,'login',login,'user_id',user_id,
         'state',state,'created_at',created_at,'handled_at',handled_at,'due',due,'score',score,'possible',possible,
         'competition',(SELECT count(*) FROM appeals b WHERE b.user_id=a.user_id AND b.handled_at IS NULL AND b.state<>'scheduled')),
         ((state='disputed'),(state='pending'),created_at,id)
      FROM appeals a WHERE (CASE $1 WHEN 'all' THEN true WHEN 'history' THEN handled_at IS NOT NULL
      ELSE handled_at IS NULL AND state<>'scheduled' END)
      AND user_id IS DISTINCT FROM $9 AND ($10 OR (user_id IS NOT NULL AND NOT dn7_protected(user_id)))
      AND ($2='' OR lower(login)=lower($2) OR user_id::text=$2
           OR (length($2)=8 AND left(id::text,8)=lower($2))
           OR (length($2)=36 AND id::text=lower($2)))
      AND ($5::bool IS NULL OR ((state='disputed'),(state='pending'),created_at,id) < ($5,$6,$7,$8))
      ORDER BY (state='disputed') DESC,(state='pending') DESC,created_at DESC,id DESC LIMIT $4 OFFSET $3")
      .bind(&p.view).bind(p.q.trim()).bind(batch.offset()).bind(batch.limit())
      .bind(after.map(|k|k.0)).bind(after.map(|k|k.1)).bind(after.map(|k|k.2)).bind(after.map(|k|k.3))
      .bind(me.id).bind(me.system_admin)
      .fetch_all(&s.pool).await?;
    let mut result = batch.response(rows)?;
    result.0["unlocked_until"] = json!(expires(&s, &me).await?);
    Ok(result)
}
fn redact(data: &mut Value) {
    if let Some(fields) = data.as_object_mut() {
        fields.retain(|k, _| {
            matches!(
                k.as_str(),
                "id" | "user_id"
                    | "login"
                    | "state"
                    | "score"
                    | "possible"
                    | "reason"
                    | "proof"
                    | "supplement"
                    | "created_at"
                    | "handled_at"
                    | "due"
                    | "approved_at"
                    | "disputed_at"
                    | "verified_contact"
                    | "evidence"
            )
        });
        fields.insert("contact".into(), json!("***@***"));
    }
    if let Some(evidence) = data.get_mut("evidence").and_then(Value::as_object_mut) {
        for category in evidence.values_mut().filter_map(Value::as_object_mut) {
            category.retain(|k, _| matches!(k.as_str(), "score" | "possible"));
        }
    }
}
pub(super) async fn view(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let id = case_id(&v)?;
    let mut data = sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(a)-'link_tag'-'revision' FROM appeals a WHERE id=$1 AND user_id IS DISTINCT FROM $2
        AND ($3 OR (user_id IS NOT NULL AND NOT dn7_protected(user_id)))",
    )
    .bind(id).bind(me.id).bind(me.system_admin)
    .fetch_one(&s.pool)
    .await?;
    let mut others = sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(a)-'link_tag'-'revision' FROM appeals a WHERE user_id=$1 AND id<>$2
        AND ($3 OR NOT dn7_protected(user_id))
        AND handled_at IS NULL AND state<>'scheduled' ORDER BY created_at DESC LIMIT 20",
    )
    .bind(data["user_id"].as_i64())
    .bind(id)
    .bind(me.system_admin)
    .fetch_all(&s.pool)
    .await?;
    if !me.system_admin {
        redact(&mut data);
        others.iter_mut().for_each(redact);
    }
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
    let (current, language): (Option<String>, String) =
        sqlx::query_as("SELECT email,coalesce(last_language,'en') FROM users WHERE id=$1")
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
        let url = format!("{}/appeal#object={token}", s.cfg.issuer);
        mail::localized(
            &mut **tx,
            s,
            uid,
            &to,
            &language,
            mail::Template::Objection(&url),
        )
        .await?;
    }
    Ok(())
}
pub(super) async fn decide(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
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
    // Hold both rows in ID order. A concurrent promotion must not make a
    // previously opened case actionable after the target becomes staff.
    sqlx::query("SELECT id FROM users WHERE id=$1 OR id=$2 ORDER BY id FOR UPDATE")
        .bind(me.id)
        .bind(uid)
        .fetch_all(&mut *tx)
        .await?;
    s.lock_staff(&mut tx, &me).await?;
    if uid == Some(me.id)
        || (!me.system_admin
            && (uid.is_none()
                || sqlx::query_scalar::<_, bool>("SELECT dn7_protected($1)")
                    .bind(uid)
                    .fetch_one(&mut *tx)
                    .await?))
    {
        return Err(sqlx::Error::RowNotFound.into());
    }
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
    let note = if action == "deny" {
        Some(required(&v, "reason", 200)?)
    } else {
        None
    };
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
      .bind(me.id).bind(id.to_string()).bind(ip(&h)).bind(json!({"decision":action,"user":uid,"reason":note}))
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
