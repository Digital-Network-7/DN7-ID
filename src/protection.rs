//! The network used for budgets is separate from the address stored in audit.
use crate::{HeaderMap, Result, State, StatusCode, Value, busy, hash, head, session, slow};
use redis::AsyncCommands;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) fn network_of(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!(
            "{}/64",
            std::net::Ipv6Addr::from(u128::from(v) & (u128::MAX << 64))
        ),
    }
}
pub(crate) fn network(h: &HeaderMap) -> &str {
    head(h, "x-dn7-network")
}

// Keep /64 as the first tier, including for callers passing an already
// normalized network. A /48 may share traffic among multiple /64s.
pub(crate) const IPV6_SCALE: i64 = 4;
pub(crate) fn ipv6_parent(key: &str) -> Option<String> {
    let ip = key
        .strip_suffix("/64")?
        .parse::<std::net::Ipv6Addr>()
        .ok()?;
    Some(format!(
        "{}/48",
        std::net::Ipv6Addr::from(u128::from(ip) & (u128::MAX << 80))
    ))
}

struct Quota<'a> {
    bucket: &'a str,
    key: &'a str,
    total: i64,
    per_network: i64,
}

impl Quota<'_> {
    // The normal and reserved shares sum to the original ceiling. Charge
    // narrower buckets first so local rejections never reduce global capacity.
    async fn charge(&self, s: &State, h: &HeaderMap, reserved: bool) -> Result<()> {
        let share = |cap: i64| if reserved { cap / 5 } else { cap - cap / 5 };
        let suffix = if reserved { "-reserved" } else { "" };
        let bucket = format!("{}{suffix}", self.bucket);
        let local = if self.bucket == "authz-total" {
            format!("authz{suffix}")
        } else {
            format!("{bucket}-{}", self.key)
        };
        let net = network(h);
        let cap = share(self.per_network);
        s.rate_exact(&local, net, cap, 60).await?;
        let parent = ipv6_parent(net).or_else(|| {
            let [a, b, c, _] = net.parse::<std::net::Ipv4Addr>().ok()?.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        });
        if let Some(parent) = parent {
            s.rate_exact(&local, &parent, 2 * cap, 60).await?;
        }
        s.rate_exact(&bucket, self.key, share(self.total), 60)
            .await?;
        Ok(())
    }

    async fn admit(
        &self,
        s: &State,
        h: &HeaderMap,
        authenticated: Option<&session::Viewer>,
    ) -> Result<()> {
        match self.charge(s, h, false).await {
            Err(e) if e.0 == StatusCode::TOO_MANY_REQUESTS => (),
            result => return result,
        }
        // The bearer path already resolved a live session. For browser
        // traffic avoid a database query unless Redis recognizes this SID.
        if authenticated.is_none() {
            let sid = hash(session::cookie(s, h, "session").ok_or_else(slow)?);
            if !s
                .redis
                .clone()
                .exists::<_, bool>(s.key("active", &sid))
                .await?
            {
                return Err(slow());
            }
            match s.session_by_hash(&sid).await {
                Ok(_) => (),
                Err(e) if e.0 == StatusCode::UNAUTHORIZED => return Err(slow()),
                Err(e) => return Err(e),
            }
        }
        self.charge(s, h, true).await
    }
}

impl State {
    // Read-only preflight checks use the same thresholds as rate().
    pub(crate) async fn network_count(&self, bucket: &str, net: &str) -> Result<i64> {
        let mut db = self.redis.clone();
        let key = self.key(bucket, net);
        let Some(parent) = ipv6_parent(net) else {
            return Ok(db.get::<_, Option<i64>>(key).await?.unwrap_or_default());
        };
        let (local, aggregate): (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(key)
            .arg(self.key(bucket, &parent))
            .query_async(&mut db)
            .await?;
        let scaled = aggregate.unwrap_or_default() / IPV6_SCALE;
        Ok(local.unwrap_or_default().max(scaled))
    }

    pub(crate) async fn authz_budget(&self, h: &HeaderMap) -> Result<()> {
        Quota {
            bucket: "authz-total",
            key: "all",
            total: 6000,
            per_network: 180,
        }
        .admit(self, h, None)
        .await
    }

    pub(crate) async fn public_ticket_budget(
        &self,
        h: &HeaderMap,
        kind: &str,
        authenticated: Option<&session::Viewer>,
    ) -> Result<()> {
        Quota {
            bucket: "guest-alloc",
            key: kind,
            total: 1200,
            per_network: 60,
        }
        .admit(self, h, authenticated)
        .await
    }

    pub(crate) async fn public_ticket(
        &self,
        h: &HeaderMap,
        kind: &str,
        data: &Value,
        seconds: u64,
    ) -> Result<String> {
        self.public_ticket_budget(h, kind, None).await?;
        self.ticket(kind, data, seconds).await
    }
}
pub(crate) fn source(
    peer: Option<IpAddr>,
    proxy: Option<IpAddr>,
    headers: &HeaderMap,
) -> Result<Option<IpAddr>> {
    let peer = peer.map(|a| a.to_canonical());
    let Some(proxy) = proxy else { return Ok(peer) };
    if peer != Some(proxy.to_canonical()) {
        return Err(crate::denied());
    }
    // The trusted ingress must replace (never append) this single address.
    let mut values = headers.get_all("x-forwarded-for").iter();
    let addr = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<IpAddr>().ok())
        .ok_or_else(busy)?
        .to_canonical();
    if values.next().is_some() || addr.is_unspecified() || addr.is_multicast() {
        return Err(busy());
    }
    Ok(Some(addr))
}

pub(crate) const WATCH_LIFE: u64 = 12 * 3600;
pub(crate) fn fresh_watch(created: i64, now: i64) -> bool {
    (0..WATCH_LIFE as i64).contains(&now.saturating_sub(created))
}

// Bound queue memory, isolate anonymous checks and keep permits in the
// blocking closure even when a caller disconnects while Argon2 is running.
pub(crate) struct PasswordPool {
    pub(super) work: Arc<Semaphore>,
    public: Arc<Semaphore>,
    pending: Arc<Semaphore>,
    private_pending: Arc<Semaphore>,
    sources: Mutex<HashMap<String, Weak<Semaphore>>>,
}
pub(crate) struct Budget {
    _slot: OwnedSemaphorePermit,
    _public: Option<OwnedSemaphorePermit>,
    _sources: Vec<OwnedSemaphorePermit>,
}
impl PasswordPool {
    pub(crate) fn new() -> Self {
        Self {
            work: Arc::new(Semaphore::new(4)),
            public: Arc::new(Semaphore::new(3)),
            pending: Arc::new(Semaphore::new(16)),
            private_pending: Arc::new(Semaphore::new(4)),
            sources: Mutex::default(),
        }
    }
    pub(crate) async fn reserve(&self, source: Option<&str>) -> Result<Budget> {
        let _waiting = if source.is_some() {
            &self.pending
        } else {
            &self.private_pending
        }
        .clone()
        .try_acquire_owned()
        .map_err(|_| slow())?;
        let mut sources = Vec::new();
        if let Some(peer) = source {
            let mut map = self.sources.lock().map_err(|_| busy())?;
            map.retain(|_, v| v.strong_count() > 0);
            let parent = ipv6_parent(peer);
            for key in [Some(peer), parent.as_deref()].into_iter().flatten() {
                let sem = map.get(key).and_then(Weak::upgrade).unwrap_or_else(|| {
                    let sem = Arc::new(Semaphore::new(2));
                    map.insert(key.to_owned(), Arc::downgrade(&sem));
                    sem
                });
                if Arc::strong_count(&sem) > 4 {
                    return Err(slow());
                }
                sources.push(sem);
            }
        }
        tokio::time::timeout(Duration::from_millis(1500), async {
            let mut permits = Vec::with_capacity(sources.len());
            for sem in sources {
                permits.push(sem.acquire_owned().await.map_err(|_| busy())?);
            }
            let public = if source.is_some() {
                Some(
                    self.public
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| busy())?,
                )
            } else {
                None
            };
            let slot = self
                .work
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| busy())?;
            Ok(Budget {
                _slot: slot,
                _public: public,
                _sources: permits,
            })
        })
        .await
        .map_err(|_| slow())?
    }
}
