//! Redis WATCH is connection-scoped. Never WATCH on the application's shared
//! connection manager. Serialize writers for a bucket inside one process, and
//! let EXEC resolve simultaneous admissions from different instances.
use super::*;
use redis::aio::MultiplexedConnection;
use tokio::sync::Mutex as AsyncMutex;

type Slot = AsyncMutex<Option<MultiplexedConnection>>;
pub(crate) struct Admissions {
    redis: redis::Client,
    slots: [Slot; 12],
}

pub(super) enum Outcome {
    Charged(i64),
    Limited(&'static str, i64),
}
impl Admissions {
    pub(crate) fn new(redis: redis::Client) -> Self {
        Self {
            redis,
            slots: Default::default(),
        }
    }

    // Fixed, lazy pool. Neither caller-controlled keys nor the number of
    // devices determine the number of connections. The reserve is isolated.
    fn slot(&self, kind: &str, reserve: bool) -> &Slot {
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
            _ => 11,
        }]
    }

    async fn connection(&self) -> Result<MultiplexedConnection> {
        let cfg = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Duration::from_secs(3))
            .set_response_timeout(Duration::from_secs(2));
        Ok(self
            .redis
            .get_multiplexed_async_connection_with_config(&cfg)
            .await?)
    }

    /// Index zero is the total. Select only the component counters that apply
    /// to the evaluated priority. The decision is retried only after a known
    /// WATCH conflict, never after a lost acknowledgement to EXEC.
    pub(super) async fn apply(
        &self,
        kind: &str,
        reserve: bool,
        keys: &[&str],
        decide: impl Fn(&[Option<i64>]) -> std::result::Result<Vec<usize>, &'static str>,
    ) -> Result<Outcome> {
        let mut slot =
            tokio::time::timeout(Duration::from_millis(500), self.slot(kind, reserve).lock())
                .await
                .map_err(|_| slow())?;
        // A cancelled or failed operation drops this connection. Only a clean,
        // unwatched connection can be placed back in the slot.
        let mut conn = match slot.take() {
            Some(conn) => conn,
            None => self.connection().await?,
        };
        let mut read = redis::pipe();
        read.cmd("WATCH").arg(keys).ignore().cmd("MGET").arg(keys);
        for attempt in 0..5 {
            let (counts,): (Vec<Option<i64>>,) = match read.query_async(&mut conn).await {
                Err(e) if attempt == 0 && e.is_connection_dropped() => {
                    conn = self.connection().await?;
                    continue;
                }
                other => other?,
            };
            if counts.len() != keys.len() {
                return Err(busy());
            }
            let selected = match decide(&counts) {
                Ok(list) => list,
                Err(reason) => {
                    redis::cmd("UNWATCH").query_async::<()>(&mut conn).await?;
                    *slot = Some(conn);
                    return Ok(Outcome::Limited(reason, counts[0].unwrap_or_default()));
                }
            };
            let mut writes = redis::pipe();
            writes.atomic();
            for index in std::iter::once(0).chain(selected) {
                writes
                    .cmd("INCR")
                    .arg(keys[index])
                    .cmd("EXPIRE")
                    .arg(keys[index])
                    .arg(60)
                    .arg("NX")
                    .ignore();
            }
            if let Some(values) = writes.query_async::<Option<Vec<i64>>>(&mut conn).await? {
                *slot = Some(conn);
                return Ok(Outcome::Charged(*values.first().ok_or_else(busy)?));
            }
            tokio::task::yield_now().await;
        }
        *slot = Some(conn);
        Err(slow())
    }
}
