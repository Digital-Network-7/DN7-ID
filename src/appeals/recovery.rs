//! The worker releases a short-lived link only after the objection period.
use super::*;

pub(super) async fn denial(s: &State, tx: &mut Tx<'_>, contact: &str, id: Uuid) -> Result<()> {
    if s.cfg.smtp.is_some() {
        let msg = format!(
            "申诉 {id} 未通过或已过期。若需要重新申请，请间隔 24 小时再试。请勿通过邮件发送密码或恢复码。"
        );
        mail::queue_on(&mut **tx, s, 0, contact, "DN7 ID 申诉结果", &msg).await?;
    }
    Ok(())
}

async fn issue(
    s: &State,
    tx: &mut Tx<'_>,
    id: Uuid,
    uid: i64,
    version: i64,
    to: &str,
) -> Result<()> {
    let t = s
        .ticket(
            "recover",
            &json!({"id":uid,"version":version,"contact":to,"appeal":id}),
            900,
        )
        .await?;
    let url = format!("{}/reset#ticket={t}", s.cfg.issuer);
    let body = format!(
        "请在 15 分钟内打开以下一次性链接重置密码。\n\n{url}\n\n确认后会绑定当前邮箱、退出全部设备并移除原二次验证。请重新设置验证器或安全密钥。\n链接过期后可在 24 小时内前往 {}/appeal#resend={id} 重新获取。请勿转发。",
        s.cfg.issuer
    );
    mail::queue_on(&mut **tx, s, uid, to, "DN7 ID 重置密码", &body).await?;
    sqlx::query("UPDATE appeals SET last_sent=now(),link_tag=$2,due=CASE WHEN state='waiting' THEN now()+interval '24 hours' ELSE due END,
         state='ready' WHERE id=$1").bind(id).bind(hash(&t)).execute(&mut **tx).await?;
    Ok(())
}
async fn due(s: &State, id: Uuid, uid: Option<i64>, ver: Option<i64>) -> Result<()> {
    let mut tx = s.pool.begin().await?;
    let valid = lock_user(&mut tx, uid, ver).await?;
    let row=sqlx::query("SELECT state,contact,verified_contact FROM appeals WHERE id=$1 AND due<=now() FOR UPDATE SKIP LOCKED")
        .bind(id).fetch_optional(&mut *tx).await?;
    let Some(row) = row else { return Ok(()) };
    let state: &str = row.get("state");
    let to: &str = row.get("contact");
    let verified = row.get::<bool, _>("verified_contact");
    if state == "waiting" && verified && valid {
        let uid = uid.ok_or_else(invalid_ticket)?;
        let other: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM users WHERE lower(email)=lower($1) AND id<>$2)
            OR EXISTS(SELECT FROM appeals WHERE user_id=$2 AND state IN ('pending','disputed'))",
        )
        .bind(to)
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        if other {
            pause_other(&mut tx, uid).await?;
        } else if s.cfg.smtp.is_some() {
            issue(s, &mut tx, id, uid, ver.ok_or_else(invalid_ticket)?, to).await?;
        } else {
            sqlx::query("UPDATE appeals SET due=now()+interval '15 minutes' WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
    } else if matches!(state, "scheduled" | "waiting" | "supplement" | "ready") {
        sqlx::query(
            "UPDATE appeals SET state='denied',handled_at=now(),due=NULL,link_tag=NULL WHERE id=$1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if verified {
            denial(s, &mut tx, to, id).await?;
        }
    }
    tx.commit().await?;
    Ok(())
}
pub(crate) async fn tick(s: &State) -> Result<()> {
    let rows = sqlx::query_as::<_, (Uuid, Option<i64>, Option<i64>)>(
        "SELECT id,user_id,revision FROM appeals
        WHERE due<=now() ORDER BY due LIMIT 64",
    )
    .fetch_all(&s.pool)
    .await?;
    for (id, uid, ver) in rows {
        due(s, id, uid, ver).await?;
    }
    Ok(())
}

pub(super) async fn resend(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let id = case_id(&v)?;
    let to = mail::valid_mail(field(&v, "contact"))?;
    s.rate("appeal-resend", ip(&h), 12, 3600).await?;
    let row=sqlx::query_as::<_,(i64,i64)>("SELECT user_id,revision FROM appeals WHERE id=$1 AND contact=$2 AND verified_contact
        AND state='ready' AND due>now()+interval '15 minutes' AND last_sent<=now()-interval '15 minutes'")
        .bind(id).bind(&to).fetch_optional(&s.pool).await?;
    if let Some((uid, version)) = row {
        let mut tx = s.pool.begin().await?;
        if lock_user(&mut tx,Some(uid),Some(version)).await?&&
            sqlx::query("SELECT id FROM appeals WHERE id=$1 AND state='ready' AND due>now()+interval '15 minutes'
               AND last_sent<=now()-interval '15 minutes' FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?.is_some(){
            s.rate("appeal-link",&id.to_string(),3,86400).await?;
            issue(&s,&mut tx,id,uid,version,&to).await?;
            tx.commit().await?;
        }
    }
    Ok(ok())
}

pub(crate) async fn recover(
    s: &State,
    h: &HeaderMap,
    data: &Value,
    ticket: &str,
    ph: &str,
) -> Result<()> {
    let uid = number(data, "id")?;
    let version = number(data, "version")?;
    let id: Uuid = field(data, "appeal")
        .parse()
        .map_err(|_| invalid_ticket())?;
    let contact = field(data, "contact");
    let mut tx = s.pool.begin().await?;
    if !lock_user(&mut tx, Some(uid), Some(version)).await? {
        return Err(invalid_ticket());
    }
    let changed=sqlx::query("UPDATE appeals SET state='recovered',handled_at=now(),due=NULL,link_tag=NULL
        WHERE id=$1 AND user_id=$2 AND contact=$3 AND link_tag=$4 AND revision=$5 AND state='ready'
        AND due>now() AND verified_contact AND proof IS NOT NULL AND possible>0 AND score*100>=possible*60")
        .bind(id).bind(uid).bind(contact).bind(hash(ticket)).bind(version).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(invalid_ticket());
    }
    let old: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(prior) = old.filter(|email| email != contact) {
        history::remember(s, &mut tx, uid, "email", &prior).await?;
        if s.cfg.smtp.is_some() {
            mail::queue_on(
                &mut *tx,
                s,
                uid,
                &prior,
                "DN7 ID 账号安全通知",
                "您的账号已通过申诉完成恢复，原邮箱已解绑。如非本人操作，请联系站主。",
            )
            .await?;
        }
    }
    sqlx::query("UPDATE users SET password_hash=$1,email=$2,totp=NULL,totp_counter=-1,auth_version=auth_version+1
        WHERE id=$3 AND auth_version=$4 AND NOT owner AND removed_at IS NULL AND deleting_at IS NULL RETURNING id")
        .bind(ph).bind(contact).bind(uid).bind(version).fetch_one(&mut *tx).await?;
    history::clear_secrets(&mut tx, uid).await?;
    sqlx::query("DELETE FROM security_keys WHERE user_id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    account::clear_authorizations(&mut tx, uid).await?;
    sqlx::query("UPDATE appeals SET handled_at=now(),state='closed',due=NULL,link_tag=NULL WHERE user_id=$1 AND handled_at IS NULL")
        .bind(uid).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip) VALUES($1,'security.recovered',$2,$3)",
    )
    .bind(uid)
    .bind(id.to_string())
    .bind(ip(h))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
