use super::*;
pub(super) struct Quota {
    pub blocked: Option<i64>,
    pub email: bool,
    pub exception: bool,
    pub similar: bool,
}

pub(super) async fn quota<'a>(
    db: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    s: &State,
    h: &HeaderMap,
    dev: &str,
    cfg: &Policy,
) -> Result<Quota> {
    // The indexed cohort lookup is bounded by the policy limit. A shared
    // network and platform can require stronger proof, never a hard quota.
    let (count,wait,exception,similar):(i64,Option<i64>,bool,bool)=sqlx::query_as(
        "SELECT count(*),ceil(extract(epoch from min(at)+$2::bigint*interval '1 day'-now()))::bigint,
        EXISTS(SELECT FROM risk_exceptions WHERE device=$1 AND expires_at>now()),
        EXISTS(SELECT FROM registration_hits WHERE cohort=$3 AND at>now()-$2::bigint*interval '1 day'
            OFFSET $4)
        FROM registration_hits WHERE device=$1 AND at>now()-$2::bigint*interval '1 day' AND NOT exception")
        .bind(dev).bind(cfg.days).bind(cohort(s,h)).bind(cfg.limit - 2).fetch_one(db).await?;
    Ok(Quota {
        blocked: if count >= cfg.limit && !exception {
            wait
        } else {
            None
        },
        email: count >= cfg.limit - 1 || (similar && s.cfg.smtp.is_some()),
        similar,
        exception: count >= cfg.limit && exception,
    })
}

pub(crate) async fn send(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    auth::guest(&s, &h).await?;
    let pass = verify::check(&s, &h, &v, "register").await?;
    // Custom forms verify even an optional address before issuing a
    // session. Never expose the authenticated email-edit API to an app.
    let custom = h.contains_key("x-dn7-direct");
    if !custom && (!flag(&pass, "interactive") || !flag(&pass, "email")) {
        return Err(needed());
    }
    let email = mail::valid_mail(field(&v, "email"))?;
    let dev = device(&s, &h).ok_or_else(needed)?;
    let q = quota(&s.pool, &s, &h, &dev, &policy(&s).await?).await?;
    if q.blocked.is_some() {
        return Err(blocked("register"));
    }
    if (!custom && !q.email) || ((q.email || q.similar) && !flag(&pass, "interactive")) {
        return Err(needed());
    }
    let ticket = mail::proof_mail(
        &s,
        &h,
        &email,
        mail::AddressPurpose::Signup {
            interactive: flag(&pass, "interactive"),
        },
    )
    .await?;
    Ok(Json(json!({"ticket":ticket})))
}

pub(crate) struct Registration {
    pub email: Option<String>,
    interactive: bool,
    dev: String,
}
pub(crate) async fn inspect(s: &State, h: &HeaderMap, v: &Value) -> Result<Registration> {
    let dev = device(s, h).ok_or_else(needed)?;
    let cfg = policy(s).await?;
    let q = quota(&s.pool, s, h, &dev, &cfg).await?;
    if let Some(wait) = q.blocked {
        event(s, h, &dev, "register", "quota", "blocked", Some(wait)).await?;
        return Err(blocked("register"));
    }
    if q.email || !field(v, "email_ticket").is_empty() {
        if s.cfg.smtp.is_none() {
            return Err(mail::unavailable());
        }
        if field(v, "email_ticket").is_empty() {
            return Err(needed());
        }
        verify::unlocked(s, &dev, "register").await?;
        let proof = mail::verify_mail(s, h, "signup", v).await?;
        let email = mail::valid_mail(field(v, "email"))?;
        // Old first-party tickets required an interactive proof to be sent.
        // An optional address must not upgrade the original verification.
        let interactive = proof["interactive"]
            .as_bool()
            .unwrap_or_else(|| !h.contains_key("x-dn7-direct"));
        if field(&proof, "email") != email || ((q.email || q.similar) && !interactive) {
            return Err(needed());
        }
        Ok(Registration {
            email: Some(email),
            interactive,
            dev,
        })
    } else {
        let proof = check(s, h, v, "register").await?;
        let interactive = flag(&proof, "interactive");
        if q.similar && !interactive {
            return Err(needed());
        }
        Ok(Registration {
            email: None,
            interactive,
            dev,
        })
    }
}

impl Registration {
    // Called while holding the existing platform registration lock.
    pub(crate) async fn record(
        &self,
        s: &State,
        h: &HeaderMap,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<()> {
        let cfg: Policy = serde_json::from_value(
            sqlx::query_scalar::<_, Value>("SELECT risk FROM platform")
                .fetch_one(&mut **tx)
                .await?,
        )?;
        let q = quota(&mut **tx, s, h, &self.dev, &cfg).await?;
        if q.blocked.is_some() {
            return Err(blocked("register"));
        }
        if (q.email && self.email.is_none()) || ((q.email || q.similar) && !self.interactive) {
            return Err(needed());
        }
        if q.exception {
            let used =
                sqlx::query("DELETE FROM risk_exceptions WHERE device=$1 AND expires_at>now()")
                    .bind(&self.dev)
                    .execute(&mut **tx)
                    .await?;
            if used.rows_affected() != 1 {
                return Err(blocked("register"));
            }
        }
        sqlx::query("INSERT INTO registration_hits(device,cohort,exception) VALUES($1,$2,$3)")
            .bind(&self.dev)
            .bind(cohort(s, h))
            .bind(q.exception)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
}
