//! Bounded admission lanes. The in-process lock only guards short-lived
//! source counts, never a Redis operation. Batch simultaneous requests into
//! one optimistic transaction per lane. Separate lanes serve live sessions.
use super::*;
use redis::aio::MultiplexedConnection;
use std::{sync::OnceLock, time::Instant};
use tokio::sync::{mpsc, oneshot};

const BATCH: usize = 32;
const BACKLOG: usize = 96;
const PER_SOURCE: usize = 8;
const MAX_WAIT: Duration = Duration::from_millis(350);

type Decision =
    Box<dyn Fn(&[Option<i64>]) -> std::result::Result<Vec<usize>, &'static str> + Send + Sync>;
struct Work {
    keys: Vec<String>,
    decide: Decision,
    reply: oneshot::Sender<Outcome>,
    queued: Instant,
    _permit: Permit,
}
#[derive(Default)]
struct Counts {
    live: HashMap<String, usize>,
    warned: Option<Instant>,
}
#[derive(Default)]
struct Lane {
    queue: OnceLock<mpsc::Sender<Work>>,
    counts: Arc<Mutex<Counts>>,
}
struct Permit(Arc<Mutex<Counts>>, String);
impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.live.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                counts.live.remove(&self.1);
            }
        }
    }
}
impl Lane {
    fn acquire(&self, source: &str) -> Option<Permit> {
        let mut counts = self.counts.lock().ok()?;
        let n = counts.live.entry(source.to_owned()).or_default();
        if *n >= PER_SOURCE {
            return None;
        }
        *n += 1;
        Some(Permit(self.counts.clone(), source.to_owned()))
    }
    fn congested(&self) -> Outcome {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if counts
            .warned
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        {
            counts.warned = Some(Instant::now());
            drop(counts);
            tracing::warn!(target:"dn7_id::capacity", event="quota_queue_pressure","admission queue is busy");
        }
        Outcome::Contended
    }
}

pub(crate) struct Admissions {
    redis: redis::Client,
    slots: [Lane; 14],
}
pub(super) enum Outcome {
    Charged(i64),
    Limited(&'static str, i64),
    Contended,
}

impl Admissions {
    pub(crate) fn new(redis: redis::Client) -> Self {
        Self {
            redis,
            slots: Default::default(),
        }
    }

    fn lane(&self, kind: &str, reserve: bool) -> &Lane {
        &self.slots[match (kind, reserve) {
            ("all", true) => 0,
            (_, true) => 1,
            ("all", false) => 2,
            ("human", false) => 3,
            ("human-step", false) => 4,
            ("authorization", false) => 5,
            ("browser-direct", false) => 6,
            ("browser-login", false) => 7,
            ("browser-logout" | "browser-signout", false) => 8,
            ("end-session", false) => 9,
            ("resume", false) => 10,
            ("app-login", false) => 11,
            ("app-logout", false) => 12,
            _ => 13,
        }]
    }
    pub(super) async fn apply(
        &self,
        kind: &str,
        reserve: bool,
        source: &str,
        keys: Vec<String>,
        decide: impl Fn(&[Option<i64>]) -> std::result::Result<Vec<usize>, &'static str>
        + Send
        + Sync
        + 'static,
    ) -> Result<Outcome> {
        let lane = self.lane(kind, reserve);
        let Some(permit) = lane.acquire(source) else {
            return Ok(lane.congested());
        };
        let sender = lane.queue.get_or_init(|| {
            let (tx, rx) = mpsc::channel(BACKLOG);
            tokio::spawn(serve(self.redis.clone(), rx));
            tx
        });
        let (reply, rx) = oneshot::channel();
        let work = Work {
            keys,
            decide: Box::new(decide),
            reply,
            queued: Instant::now(),
            _permit: permit,
        };
        match sender.try_send(work) {
            Ok(()) => match rx.await.map_err(|_| busy())? {
                Outcome::Contended => Ok(lane.congested()),
                outcome => Ok(outcome),
            },
            Err(mpsc::error::TrySendError::Full(_)) => Ok(lane.congested()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(busy()),
        }
    }
}

async fn serve(client: redis::Client, mut rx: mpsc::Receiver<Work>) {
    let cfg = redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Duration::from_secs(2))
        .set_response_timeout(Duration::from_secs(2));
    let mut connection = None;
    let mut batch = Vec::with_capacity(BATCH);
    while rx.recv_many(&mut batch, BATCH).await > 0 {
        let mut ready = Vec::with_capacity(batch.len());
        for item in batch.drain(..) {
            if item.reply.is_closed() {
                continue;
            }
            if item.queued.elapsed() > MAX_WAIT {
                let _ = item.reply.send(Outcome::Contended);
            } else {
                ready.push(item);
            }
        }
        if ready.is_empty() {
            continue;
        }
        // A dropped reply after EXEC must never trigger a second transaction.
        // Discard the connection on every error, even an interrupted UNWATCH.
        let mut conn = match connection.take() {
            Some(c) => c,
            None => match client
                .get_multiplexed_async_connection_with_config(&cfg)
                .await
            {
                Ok(c) => c,
                Err(_) => continue,
            },
        };
        match settle(&mut conn, &ready).await {
            Ok(results) => {
                connection = Some(conn);
                for (item, outcome) in ready.into_iter().zip(results) {
                    let _ = item.reply.send(outcome);
                }
            }
            Err(_) => {
                tracing::warn!(target:"dn7_id::capacity",event="quota_unavailable","admission store unavailable")
            }
        }
    }
}

async fn settle(conn: &mut MultiplexedConnection, batch: &[Work]) -> Result<Vec<Outcome>> {
    let mut names = Vec::new();
    let mut positions = HashMap::new();
    let layouts: Vec<Vec<usize>> = batch
        .iter()
        .map(|item| {
            item.keys
                .iter()
                .map(|k| {
                    *positions.entry(k.as_str()).or_insert_with(|| {
                        names.push(k.as_str());
                        names.len() - 1
                    })
                })
                .collect()
        })
        .collect();
    let mut read = redis::pipe();
    read.cmd("WATCH")
        .arg(&names)
        .ignore()
        .cmd("MGET")
        .arg(&names);
    for _ in 0..5 {
        let (mut counts,): (Vec<Option<i64>>,) = read.query_async(conn).await?;
        if counts.len() != names.len() {
            return Err(busy());
        }
        let mut delta = vec![0i64; names.len()];
        let mut results = Vec::with_capacity(batch.len());
        for (item, layout) in batch.iter().zip(&layouts) {
            if item.reply.is_closed() || item.queued.elapsed() > MAX_WAIT {
                results.push(Outcome::Contended);
                continue;
            }
            let current: Vec<_> = layout.iter().map(|&i| counts[i]).collect();
            match (item.decide)(&current) {
                Ok(indices) => {
                    for i in std::iter::once(0).chain(indices) {
                        let pos = layout[i];
                        *counts[pos].get_or_insert(0) += 1;
                        delta[pos] += 1;
                    }
                    results.push(Outcome::Charged(counts[layout[0]].unwrap_or_default()));
                }
                Err(reason) => {
                    results.push(Outcome::Limited(reason, current[0].unwrap_or_default()))
                }
            }
        }
        if delta.iter().all(|n| *n == 0) {
            redis::cmd("UNWATCH").query_async::<()>(conn).await?;
            return Ok(results);
        }
        let mut writes = redis::pipe();
        writes.atomic();
        for (name, n) in names.iter().zip(delta) {
            if n == 0 {
                continue;
            }
            writes
                .cmd("INCRBY")
                .arg(name)
                .arg(n)
                .cmd("EXPIRE")
                .arg(name)
                .arg(60)
                .arg("NX")
                .ignore();
        }
        if writes
            .query_async::<Option<Vec<i64>>>(conn)
            .await?
            .is_some()
        {
            return Ok(results);
        }
        // Only an explicit optimistic conflict is safe to retry.
        tokio::task::yield_now().await;
    }
    Ok(batch.iter().map(|_| Outcome::Contended).collect())
}
