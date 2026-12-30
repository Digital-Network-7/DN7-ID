use super::*;
pub(super) struct Quota {
    pub blocked: Option<i64>,
    pub email: bool,
    pub exception: bool,
    pub known: bool,
}

pub(super) async fn quota<'a>(
    db: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    dev: &str,
    cfg: &Policy,
) -> Result<Quota> {
    let (count,wait,exception):(i64,Option<i64>,bool)=sqlx::query_as(
        "SELECT count(*),ceil(extract(epoch from min(at)+$2::bigint*interval '1 day'-now()))::bigint,
        EXISTS(SELECT FROM risk_exceptions WHERE device=$1 AND expires_at>now())
        FROM registration_hits WHERE device=$1 AND at>now()-$2::bigint*interval '1 day' AND NOT exception")
        .bind(dev).bind(cfg.days).fetch_one(db).await?;
    Ok(Quota {
        blocked: if count >= cfg.limit && !exception {
            wait
        } else {
            None
        },
        email: count >= cfg.limit - 1,
        known: count > 0,
        exception: count >= cfg.limit && exception,
    })
}

pub(super) async fn send(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    auth::guest(&s, &h).await?;
    let pass = verify::check(&s, &h, &v, "register").await?;
    if !flag(&pass, "interactive") || !flag(&pass, "email") {
        return Err(needed());
    }
    let email = mail::valid_mail(field(&v, "email"))?;
    let dev = device(&s, &h).ok_or_else(needed)?;
    if !quota(&s.pool, &dev, &policy(&s).await?).await?.email {
        return Err(needed());
    }
    let ticket = mail::proof_mail(&s, &h, "signup", &email, "").await?;
    Ok(Json(json!({"ticket":ticket})))
}

pub(crate) struct Registration {
    pub email: Option<String>,
    dev: String,
}
pub(crate) async fn inspect(s: &State, h: &HeaderMap, v: &Value) -> Result<Registration> {
    let dev = device(s, h).ok_or_else(needed)?;
    let cfg = policy(s).await?;
    let q = quota(&s.pool, &dev, &cfg).await?;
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
        if field(&proof, "email") != email {
            return Err(needed());
        }
        Ok(Registration {
            email: Some(email),
            dev,
        })
    } else {
        check(s, h, v, "register").await?;
        Ok(Registration { email: None, dev })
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
        let q = quota(&mut **tx, &self.dev, &cfg).await?;
        if q.blocked.is_some() {
            return Err(blocked("register"));
        }
        if q.email && self.email.is_none() {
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
