use crate::*;
use axum::{extract::State as S, routing::post};
use chrono::{DateTime, Utc};

pub async fn clean(s: &State) -> Result<usize> {
    let mut tx = s.pool.begin().await?;
    let ids=sqlx::query_scalar::<_,i64>("SELECT id FROM users WHERE deleting_at<=now()-interval '15 days' AND removed_at IS NULL AND NOT system_admin LIMIT 64 FOR UPDATE SKIP LOCKED")
        .fetch_all(&mut *tx).await?;
    for id in &ids {
        sqlx::query("DELETE FROM outbox WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT dn7_event($1,'account.removed')")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        // Services can have user data even without a direct OIDC login.
        sqlx::query("INSERT INTO outbox(client_id,user_id,kind,payload,state)
          SELECT DISTINCT c.id,$1,'account.removed','{}',
             CASE WHEN c.enabled AND c.webhook IS NOT NULL THEN 'queued' ELSE 'waiting' END
          FROM delegation_receivers l JOIN clients c ON c.id=l.target_id
          WHERE l.user_id=$1
            AND NOT EXISTS(SELECT FROM outbox x WHERE x.user_id=$1 AND x.client_id=c.id AND x.kind='account.removed')")
            .bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM delegation_receivers WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM delegation_links WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM pairwise_subjects WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM grants WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM memberships WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM passkeys WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM account_history WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM appeals WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM avatars WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE names SET user_id=NULL,expires_at=coalesce(expires_at,now()+interval '90 days') WHERE user_id=$1").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM appeals a USING users u WHERE u.id=$1 AND lower(a.login) IN (lower(u.username),lower(u.email),u.id::text)").bind(id).execute(&mut *tx).await?;
        sqlx::query("UPDATE users SET username=NULL,nickname='用户已注销',avatar=NULL,email=NULL,password_hash=NULL,totp=NULL,totp_counter=-1,
             language=NULL,timezone=NULL,last_language=NULL,
             auth_version=auth_version+1,ban_reason=NULL,banned_until=NULL,removed_at=now(),deleting_at=NULL,renamed_at=NULL,handle=gen_random_uuid() WHERE id=$1")
            .bind(id).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO audit(user_id,action) VALUES($1,'account.removed')")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    for query in [
        "DELETE FROM access_tokens WHERE digest IN(SELECT digest FROM access_tokens WHERE expires_at<=now() AND refresh_digest IS NULL LIMIT 1000)",
        "DELETE FROM sessions WHERE sid IN(SELECT sid FROM sessions WHERE expires_at<=now() OR last_seen<=now()-CASE WHEN remembered THEN interval '7 days' ELSE interval '30 minutes' END LIMIT 1000)",
        "DELETE FROM app_logout_preferences WHERE (browser_key,client_id) IN (SELECT browser_key,client_id FROM app_logout_preferences WHERE expires_at<=now() LIMIT 1000) AND expires_at<=now()",
        "DELETE FROM failed_login_notices WHERE retry_at<=now()",
        "DELETE FROM revoked_sessions WHERE expires_at<=now()",
        "DELETE FROM names WHERE expires_at<=now()",
        "UPDATE users SET banned_until=NULL,ban_reason=NULL WHERE id IN (SELECT id FROM users WHERE banned_until<=now() ORDER BY banned_until LIMIT 2000 FOR UPDATE SKIP LOCKED) AND banned_until<=now()",
        "DELETE FROM memberships WHERE expires_at<=now()",
        "SELECT dn7_expire_audit()",
        "SELECT dn7_expire_application_events()",
        "DELETE FROM appeals WHERE id IN (SELECT id FROM appeals WHERE handled_at<now()-interval '90 days' LIMIT 2000 FOR UPDATE SKIP LOCKED)",
        "DELETE FROM registration_hits WHERE id IN (SELECT id FROM registration_hits WHERE at<now()-interval '90 days' LIMIT 2000 FOR UPDATE SKIP LOCKED)",
        "DELETE FROM risk_events WHERE id IN (SELECT id FROM risk_events WHERE at<now()-interval '90 days' LIMIT 2000 FOR UPDATE SKIP LOCKED)",
        "DELETE FROM risk_exceptions WHERE device IN (SELECT device FROM risk_exceptions WHERE expires_at<=now() LIMIT 2000 FOR UPDATE SKIP LOCKED)",
        "DELETE FROM account_history WHERE id IN (SELECT id FROM account_history WHERE at<now()-interval '365 days' OR (kind IN ('device','network') AND at<now()-interval '90 days') LIMIT 2000 FOR UPDATE SKIP LOCKED)",
        "DELETE FROM outbox WHERE (finished_at<now()-interval '30 days' AND (kind<>'account.removed' OR state='sent')) OR (state='waiting' AND kind<>'account.removed' AND created_at<now()-interval '7 days')",
        "UPDATE outbox SET state='queued',due=now() WHERE state='sending' AND due<now()-interval '5 minutes'",
    ] {
        sqlx::query(query).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    appeals::tick(s).await?;
    Ok(ids.len())
}
async fn run(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.verified_admin(&h).await?;
    s.rate("maintenance", &me.id.to_string(), 5, 60).await?;
    let count = clean(&s).await?;
    s.audit(
        Some(me.id),
        "admin.maintenance",
        None,
        ip(&h),
        json!({"removed":count}),
    )
    .await?;
    Ok(Json(json!({"removed":count})))
}

#[derive(sqlx::FromRow)]
struct Event {
    id: Uuid,
    language: Option<String>,
    client_id: Option<String>,
    user_id: i64,
    kind: String,
    payload: String,
    attempt: i32,
    created_at: DateTime<Utc>,
}
enum Delivery {
    Acknowledged,
    Rejected,
}
pub(crate) fn signed_body(
    send: reqwest::RequestBuilder,
    value: &Value,
    signing: &[u8],
    timestamp: i64,
) -> anyhow::Result<reqwest::RequestBuilder> {
    use hmac::{Hmac, Mac};
    let body = serde_json::to_vec(value)?;
    let timestamp = timestamp.to_string();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(signing)?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(&body);
    Ok(send
        .header("content-type", "application/json")
        .header("x-dn7-signature", hex::encode(mac.finalize().into_bytes()))
        .header("x-dn7-time", timestamp)
        .body(body))
}

impl Event {
    fn signed_webhook(
        &self,
        send: reqwest::RequestBuilder,
        data: Value,
        signing: &[u8],
        timestamp: i64,
    ) -> anyhow::Result<reqwest::RequestBuilder> {
        signed_body(
            send,
            &json!({"type":self.kind,"user_id":self.user_id,
            "at":self.created_at,"id":self.id,"data":data}),
            signing,
            timestamp,
        )
    }

    fn delivery_state(&self, delivery: Option<Delivery>) -> &'static str {
        match delivery {
            Some(Delivery::Acknowledged) if self.kind == "account.removed" => "waiting",
            Some(Delivery::Acknowledged) => "sent",
            Some(Delivery::Rejected) => "failed",
            None if self.attempt >= 8 => "failed",
            None => "queued",
        }
    }

    // Permanent rejections do not consume the retry budget for other jobs.
    async fn deliver(&self, s: &State) -> anyhow::Result<Delivery> {
        if let Some(client) = &self.client_id {
            let standard = self.kind == "oidc.logout";
            let data: Value = serde_json::from_str(&self.payload)?;
            let (webhook, encrypted) = if standard {
                let Some(address)=sqlx::query_scalar::<_,String>("SELECT backchannel_logout_uri FROM clients WHERE id=$1 AND enabled AND app_type='internal' AND backchannel_logout_uri=$2")
                    .bind(client).bind(field(&data,"target")).fetch_optional(&s.pool).await? else { return Ok(Delivery::Rejected); };
                (address, None)
            } else {
                sqlx::query_as::<_, (String, Option<String>)>(
                    "SELECT c.webhook,c.hook_key FROM clients c
                     WHERE c.id=$1 AND c.enabled AND c.app_type='internal' AND c.webhook IS NOT NULL
                       AND ($2<>'groups.changed' OR EXISTS (
                           SELECT FROM grants g WHERE g.client_id=c.id AND g.user_id=$3
                             AND g.revoked_at IS NULL AND g.since<=$4))",
                )
                .bind(client)
                .bind(&self.kind)
                .bind(self.user_id)
                .bind(self.created_at)
                .fetch_one(&s.pool)
                .await?
            };
            let url = url::Url::parse(&webhook)?;
            let http = crate::outbound::client(&url).await?;
            let send = http.post(url);
            let response = if standard {
                let sid = Uuid::parse_str(field(&data, "sid"))?;
                let token = oidc::logout_token(&s.cfg, client, self.user_id, sid, self.id)
                    .await
                    .map_err(|_| anyhow::anyhow!("logout signing failed"))?;
                send.form(&[("logout_token", token)]).send().await?
            } else {
                let key =
                    encrypted.ok_or_else(|| anyhow::anyhow!("missing webhook signing key"))?;
                let signing = s
                    .open(client, &key)
                    .map_err(|_| anyhow::anyhow!("invalid webhook signing key"))?;
                self.signed_webhook(send, data, &signing, Utc::now().timestamp())?
                    .send()
                    .await?
            };
            if standard
                && response.status().is_client_error()
                && !matches!(response.status().as_u16(), 408 | 429)
            {
                return Ok(Delivery::Rejected);
            }
            anyhow::ensure!(
                response.status().is_success(),
                "application did not acknowledge delivery"
            );
        } else {
            if !mail::send(
                s,
                self.id,
                self.user_id,
                &self.kind,
                &self.payload,
                self.language.as_deref(),
            )
            .await?
            {
                return Ok(Delivery::Rejected);
            }
        }
        Ok(Delivery::Acknowledged)
    }
}
async fn claim(s: &State) -> Result<Option<Event>> {
    let next=sqlx::query_as::<_,Event>("UPDATE outbox SET state='sending',attempt=attempt+1,due=now()
       WHERE id=(SELECT id FROM outbox WHERE state='queued' AND due<=now()
           AND (client_id IS NOT NULL OR kind<>'account.removed') ORDER BY due FOR UPDATE SKIP LOCKED LIMIT 1)
       RETURNING id,client_id,coalesce(user_id,0) AS user_id,kind,payload,language,attempt,created_at").fetch_optional(&s.pool).await?;
    Ok(next)
}
async fn dispatch(s: &State, event: Event) -> Result<()> {
    let expired =
        event.kind == "mail" && event.created_at + chrono::Duration::minutes(10) <= Utc::now();
    let delivery = if expired {
        Some(Delivery::Rejected)
    } else {
        tokio::time::timeout(Duration::from_secs(15), event.deliver(s))
            .await
            .ok()
            .and_then(|r| r.ok())
    };
    let state = event.delivery_state(delivery);
    if state == "failed" {
        tracing::warn!(id=%event.id,kind=%event.kind,"notification delivery stopped");
    }
    sqlx::query("UPDATE outbox SET state=$2, due=now()+$3::bigint*interval '1 second',
       finished_at=CASE WHEN $2 IN ('queued','waiting') THEN NULL ELSE now() END,
       payload=CASE WHEN kind='mail' AND $2<>'queued' THEN '' ELSE payload END WHERE id=$1 AND state='sending'")
       .bind(event.id).bind(state).bind(3_i64.pow(event.attempt.min(7) as u32)).execute(&s.pool).await?;
    Ok(())
}
pub async fn worker(s: State) {
    // Long-running SMTP and webhook calls must not hold up expiry/deletion work.
    let maintenance = async {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if clean(&s).await.is_err() {
                tracing::error!("maintenance failed")
            }
        }
    };
    let delivery = async {
        let mut running = tokio::task::JoinSet::new();
        loop {
            while let Some(outcome) = running.try_join_next() {
                if !matches!(outcome, Ok(Ok(()))) {
                    tracing::error!("notification completion could not be recorded")
                }
            }
            if running.len() >= 4 {
                if !matches!(running.join_next().await, Some(Ok(Ok(())))) {
                    tracing::error!("notification task interrupted")
                }
                continue;
            }
            match claim(&s).await {
                Ok(Some(event)) => {
                    let state = s.clone();
                    running.spawn(async move { dispatch(&state, event).await });
                }
                Ok(None) => tokio::time::sleep(Duration::from_millis(800)).await,
                Err(_) => {
                    tracing::warn!("notification queue unavailable");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
    };
    tokio::join!(maintenance, delivery, services::events::worker(s.clone()));
}
async fn report(
    S(s): S<State>,
    h: HeaderMap,
    axum::extract::Query(p): axum::extract::Query<List>,
) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let batch = p.scroll::<pagination::JobKey>(&s, me.id, "jobs")?;
    let (at, id) = batch.after.unzip();
    if p.view == "manual" {
        let items=sqlx::query_as("SELECT jsonb_build_object('id',id,'client_id',payload::jsonb->>'client_id',
            'name',payload::jsonb->>'name','subject',payload::jsonb->>'subject',
            'at',created_at,'state',state,'kind',kind,'result',cleanup_result), (created_at,id) FROM outbox
            WHERE kind='account.removed' AND client_id IS NULL AND state IN ('waiting','failed')
            AND ($3::timestamptz IS NULL OR (created_at,id) > ($3,$4))
            ORDER BY created_at,id LIMIT $2 OFFSET $1")
            .bind(batch.offset()).bind(batch.limit()).bind(at).bind(id).fetch_all(&s.pool).await?;
        return batch.response(items);
    }
    let items=sqlx::query_as("SELECT jsonb_build_object('id',id,'client_id',CASE WHEN kind='account.removed'
        AND client_id IS NULL THEN payload::jsonb->>'client_id' ELSE client_id END,
        'manual',kind='account.removed' AND client_id IS NULL,'kind',kind,'state',state,'at',created_at,'finished_at',finished_at,'attempt',attempt,'result',cleanup_result), (created_at,id)
        FROM outbox WHERE $3::timestamptz IS NULL OR (created_at,id) < ($3,$4)
        ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $1")
        .bind(batch.offset()).bind(batch.limit()).bind(at).bind(id).fetch_all(&s.pool).await?;
    batch.response(items)
}
pub(crate) fn valid_cleanup(result: &str) -> bool {
    matches!(
        result,
        "deleted" | "anonymized" | "no_data" | "retained_by_law" | "failed"
    )
}

async fn resolve(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let admin = s.verified_admin(&h).await?;
    let id = Uuid::parse_str(field(&v, "id")).map_err(|_| bad("无效的任务编号"))?;
    let outcome = field(&v, "result");
    if !flag(&v, "confirm") || !valid_cleanup(outcome) {
        return Err(bad("请核对站点标识并确认实际处理结果"));
    }
    let recorded=sqlx::query("WITH report AS(
        UPDATE outbox SET state=CASE WHEN $2='failed' THEN 'failed' ELSE 'sent' END,
        cleanup_result=$2,finished_at=now() WHERE id=$1 AND kind='account.removed' AND client_id IS NULL
          AND state IN ('waiting','failed') AND cleanup_result IS DISTINCT FROM $2
        RETURNING user_id,payload::jsonb->>'client_id' AS app,id,cleanup_result)
        INSERT INTO audit(user_id,action,target,ip,detail) SELECT user_id,'account.cleanup_report',app,$3,
        jsonb_build_object('id',id,'result',cleanup_result,'operator',$4::bigint,'manual',true) FROM report")
        .bind(id).bind(outcome).bind(ip(&h)).bind(admin.id).execute(&s.pool).await?;
    if recorded.rows_affected() != 1 {
        return Err(conflict("该任务已处理，或不属于待人工处理的记录"));
    }
    Ok(ok())
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/admin/jobs", get(report))
        .route("/admin/jobs/run", post(run))
        .route("/admin/jobs/resolve", post(resolve))
}

#[cfg(test)]
mod webhook_tests {
    use super::*;
    use hmac::{Hmac, Mac};

    fn group_change() -> Event {
        Event {
            id: Uuid::parse_str("e4c7d334-9b38-46c5-8677-b7f0386135cf").unwrap(),
            language: None,
            client_id: Some("demo".into()),
            user_id: 10002,
            kind: "groups.changed".into(),
            payload: "{}".into(),
            attempt: 1,
            created_at: "2025-01-02T00:00:00Z".parse().unwrap(),
        }
    }

    #[test]
    fn groups_changed_signs_the_exact_event_body_and_delivery_time() {
        let event = group_change();
        let data = serde_json::from_str(&event.payload).unwrap();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let send = http.post("https://example.invalid/events");
        let request = event
            .signed_webhook(send, data, b"offline-test-key", 1_735_776_123)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url().as_str(), "https://example.invalid/events");
        let headers = request.headers();
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(headers["x-dn7-time"], "1735776123");
        let body = request.body().unwrap().as_bytes().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(body).unwrap(),
            json!({"id":"e4c7d334-9b38-46c5-8677-b7f0386135cf","type":"groups.changed",
                "user_id":10002,"at":"2025-01-02T00:00:00Z","data":{}})
        );
        let signature = hex::decode(headers["x-dn7-signature"].as_bytes()).unwrap();
        let mut verifier = Hmac::<sha2::Sha256>::new_from_slice(b"offline-test-key").unwrap();
        verifier.update(b"1735776123.");
        verifier.update(body);
        verifier.verify_slice(&signature).unwrap();
    }

    #[test]
    fn groups_changed_retries_only_transient_failures_within_budget() {
        let mut event = group_change();
        assert_eq!(event.delivery_state(Some(Delivery::Rejected)), "failed");
        assert_eq!(event.delivery_state(None), "queued");
        event.attempt = 7;
        assert_eq!(event.delivery_state(None), "queued");
        event.attempt = 8;
        assert_eq!(event.delivery_state(None), "failed");
        assert_eq!(event.delivery_state(Some(Delivery::Acknowledged)), "sent");
    }
}
