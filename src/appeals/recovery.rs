//! The worker releases a short-lived link only after the objection period.
use super::*;

pub(super) async fn denial(s: &State, tx: &mut Tx<'_>, contact: &str, id: Uuid) -> Result<()> {
    if s.cfg.smtp.is_some() {
        contact_mail(s, tx, id, 0, contact, mail::Template::Denied(id)).await?;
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
    let resend = format!("{}/appeal#resend={id}", s.cfg.issuer);
    contact_mail(
        s,
        tx,
        id,
        uid,
        to,
        mail::Template::Recovery {
            url: &url,
            resend: &resend,
        },
    )
    .await?;
    sqlx::query("UPDATE appeals SET last_sent=now(),link_tag=$2,due=CASE WHEN state='waiting' THEN now()+interval '24 hours' ELSE due END,
         state='ready' WHERE id=$1").bind(id).bind(hash(&t)).execute(&mut **tx).await?;
    Ok(())
}
async fn due(s: &State, id: Uuid, uid: Option<i64>, ver: Option<i64>) -> Result<()> {
    let mut tx = s.pool.begin().await?;
    let valid = lock_user(&mut tx, uid, ver).await?;
    let row=sqlx::query("SELECT state,contact,verified_contact,(possible>0 AND score*100>=possible*60 AND proof IS NULL) AS needs_proof FROM appeals WHERE id=$1 AND due<=now() FOR UPDATE SKIP LOCKED")
        .bind(id).fetch_optional(&mut *tx).await?;
    let Some(row) = row else { return Ok(()) };
    let state: &str = row.get("state");
    let to: &str = row.get("contact");
    let verified = row.get::<bool, _>("verified_contact");
    // Only decide whether to send a supplement link or decline at the same
    // randomized processing deadline. The 72-hour window begins at dispatch.
    if state == "scheduled" && verified && valid && row.get::<bool, _>("needs_proof") {
        if s.cfg.smtp.is_none() {
            sqlx::query("UPDATE appeals SET due=now()+interval '15 minutes' WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query(
                "UPDATE appeals SET state='supplement',due=now()+interval '72 hours' WHERE id=$1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            supplement_mail(s, &mut tx, id, to).await?;
        }
    } else if state == "waiting" && verified && valid {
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
    let (old, language): (Option<String>, String) =
        sqlx::query_as("SELECT email,coalesce(last_language,'en') FROM users WHERE id=$1")
            .bind(uid)
            .fetch_one(&mut *tx)
            .await?;
    if let Some(prior) = old.filter(|email| email != contact) {
        history::remember(s, &mut tx, uid, "email", &prior).await?;
        if s.cfg.smtp.is_some() {
            mail::localized(
                &mut *tx,
                s,
                uid,
                &prior,
                &language,
                mail::Template::Unlinked,
            )
            .await?;
        }
    }
    // Recovery clears the authenticator. Never carry operator authority
    // over to a newly recovered account without explicit re-enrolment.
    sqlx::query(
        "DELETE FROM memberships m USING roles r WHERE m.role_id=r.id
        AND r.builtin AND r.name='DN7-ID 管理员' AND m.user_id=$1",
    )
    .bind(uid)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE users SET password_hash=$1,email=$2,totp=NULL,totp_counter=-1,auth_version=auth_version+1
        WHERE id=$3 AND auth_version=$4 AND NOT system_admin AND removed_at IS NULL AND deleting_at IS NULL RETURNING id")
        .bind(ph).bind(contact).bind(uid).bind(version).fetch_one(&mut *tx).await?;
    history::clear_secrets(&mut tx, uid).await?;
    sqlx::query("DELETE FROM passkeys WHERE user_id=$1")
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
