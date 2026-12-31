//! The network used for budgets is separate from the address stored in audit.
use crate::{HeaderMap, Result, busy, head, slow};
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
    _source: Option<OwnedSemaphorePermit>,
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
        let network = if let Some(peer) = source {
            let mut map = self.sources.lock().map_err(|_| busy())?;
            map.retain(|_, v| v.strong_count() > 0);
            let sem = map.get(peer).and_then(Weak::upgrade).unwrap_or_else(|| {
                let sem = Arc::new(Semaphore::new(2));
                map.insert(peer.to_owned(), Arc::downgrade(&sem));
                sem
            });
            if Arc::strong_count(&sem) > 4 {
                return Err(slow());
            }
            Some(sem)
        } else {
            None
        };
        tokio::time::timeout(Duration::from_millis(1500), async {
            let network = match network {
                Some(sem) => Some(sem.acquire_owned().await.map_err(|_| busy())?),
                None => None,
            };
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
                _source: network,
            })
        })
        .await
        .map_err(|_| slow())?
    }
}
