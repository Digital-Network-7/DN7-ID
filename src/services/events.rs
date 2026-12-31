use super::*;

#[derive(Deserialize, Default)]
pub(super) struct EventsQuery {
    #[serde(default)]
    cursor: i64,
}

// The cursor advances across entries addressed to other consumers, too.
// It never passes an unseen entry for this recipient.
pub(super) async fn pull(
    S(s): S<State>,
    h: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Value>> {
    let c = caller(&s, &h).await?;
    c.production()?;
    let mut tx = consistent(&s).await?;
    let mut body = directory::stamp(&mut tx).await?;
    if q.cursor < body["floor_cursor"].as_i64().ok_or_else(busy)?
        || q.cursor > body["cursor"].as_i64().ok_or_else(busy)?
    {
        return Err(Error(
            StatusCode::CONFLICT,
            "snapshot_required",
            "请重新同步应用安全状态",
        ));
    }
    let mut rows = sqlx::query_as::<_, Record>(
        "SELECT e.* FROM application_deliveries d
   JOIN application_events e ON d.cursor=e.cursor WHERE d.recipient=$1 AND d.cursor>$2
   ORDER BY d.cursor LIMIT 101",
    )
    .bind(c.id)
    .bind(q.cursor)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let more = rows.len() > 100;
    if more {
        rows.truncate(100);
        body["cursor"] = json!(rows[99].cursor);
    }
    body["more"] = json!(more);
    body["items"] = Value::Array(rows.iter().map(Record::view).collect());
    Ok(Json(body))
}

#[derive(Deserialize)]
pub(super) struct Ack {
    event_id: Uuid,
}
pub(super) async fn ack(S(s): S<State>, h: HeaderMap, Form(f): Form<Ack>) -> Result<Json<Value>> {
    let c = caller(&s, &h).await?;
    c.production()?;
    sqlx::query(
        "UPDATE application_deliveries d SET state='sent' FROM application_events e
   WHERE d.recipient=$1 AND d.cursor=e.cursor AND e.id=$2 RETURNING d.cursor",
    )
    .bind(c.id)
    .bind(f.event_id)
    .fetch_one(&s.pool)
    .await?;
    Ok(ok())
}

#[derive(FromRow)]
struct Record {
    id: Uuid,
    cursor: i64,
    application_id: String,
    kind: String,
    created_at: DateTime<Utc>,
    data: Value,
}
impl Record {
    fn view(&self) -> Value {
        json!({"id":self.id,"type":self.kind,"application_id":self.application_id,"at":self.created_at,
         "cursor":self.cursor,"topic":if self.kind.starts_with("delegation."){"delegations.changed"}else{"applications.changed"},
         "data":self.data})
    }
}
#[derive(FromRow)]
struct Delivery {
    recipient: String,
    attempt: i32,
    #[sqlx(flatten)]
    event: Record,
}
impl Delivery {
    async fn deliver(&self, s: &State) -> anyhow::Result<()> {
        let (dest, sealed) = sqlx::query_as::<_, (String, String)>(
            "SELECT webhook,hook_key FROM clients
      WHERE id=$1 AND enabled AND app_type='internal' AND debug_parent IS NULL
      AND webhook IS NOT NULL AND hook_key IS NOT NULL",
        )
        .bind(&self.recipient)
        .fetch_one(&s.pool)
        .await?;
        let url = url::Url::parse(&dest)?;
        let signing = s
            .open(&self.recipient, &sealed)
            .map_err(|_| anyhow::anyhow!("delivery key unavailable"))?;
        let send = outbound::client(&url)
            .await?
            .post(url)
            .header("x-dn7-stream", "applications");
        let response =
            jobs::signed_body(send, &self.event.view(), &signing, Utc::now().timestamp())?
                .send()
                .await?;
        anyhow::ensure!(response.status().is_success(), "event delivery failed");
        Ok(())
    }
}

async fn next(s: &State) -> Result<Option<Delivery>> {
    Ok(sqlx::query_as("WITH job AS (
    UPDATE application_deliveries SET state='sending',attempt=attempt+1,due=now()+interval '1 minute'
    WHERE (recipient,cursor)=(SELECT recipient,cursor FROM application_deliveries
     WHERE state IN ('queued','sending') AND due<=now() ORDER BY due LIMIT 1 FOR UPDATE SKIP LOCKED)
    RETURNING recipient,attempt,cursor)
    SELECT job.recipient,job.attempt,e.* FROM job JOIN application_events e USING(cursor)")
   .fetch_optional(&s.pool).await?)
}
async fn dispatch(s: State, job: Delivery) -> Result<()> {
    let delivered = matches!(
        tokio::time::timeout(Duration::from_secs(10), job.deliver(&s)).await,
        Ok(Ok(()))
    );
    let state = if delivered {
        "sent"
    } else if job.attempt >= 8 {
        "failed"
    } else {
        "queued"
    };
    if state == "failed" {
        tracing::warn!(event=%job.event.id,"application event awaiting pull");
    }
    sqlx::query(
        "UPDATE application_deliveries SET state=$1,due=now()+$2*interval '1 second'
     WHERE recipient=$3 AND cursor=$4 AND state='sending' AND attempt=$5",
    )
    .bind(state)
    .bind(3_i32.pow(job.attempt.min(7) as u32) as f64)
    .bind(job.recipient)
    .bind(job.event.cursor)
    .bind(job.attempt)
    .execute(&s.pool)
    .await?;
    Ok(())
}

pub(crate) async fn worker(s: State) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        if tasks.len() >= 4 {
            let _ = tasks.join_next().await;
        }
        while let Some(result) = tasks.try_join_next() {
            if !matches!(result, Ok(Ok(()))) {
                tracing::warn!("application delivery interrupted");
            }
        }
        match next(&s).await {
            Ok(Some(job)) => {
                tasks.spawn(dispatch(s.clone(), job));
            }
            idle => {
                if idle.is_err() {
                    tracing::warn!("application event queue unavailable");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
