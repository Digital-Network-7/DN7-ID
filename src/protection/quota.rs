//! Per-minute admission. Network and purpose counters are checked together
//! before charging the shared ceiling. No address or account is a metric label.
use super::*;
use crate::risk;

struct Quota<'a> {
    bucket: &'static str,
    key: &'a str,
    operation: Option<&'a str>,
    total: i64,
    per_network: i64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Priority {
    Ordinary,
    Known,
    Verified,
    Session,
}

impl Priority {
    fn ceiling(self, cap: i64) -> i64 {
        match self {
            Self::Ordinary => cap * 85 / 100,
            Self::Known => cap * 93 / 100,
            Self::Verified | Self::Session => cap,
        }
    }
    fn network_cap(self, cap: i64, pressure: i64) -> i64 {
        let divisor = match pressure {
            0..=49 => 1,
            50..=69 => 2,
            70..=79 => 4,
            _ => 8,
        };
        // Even a verified browser shares the original network and parent cap.
        let divisor = match self {
            Self::Ordinary => divisor,
            Self::Known => divisor.min(3),
            Self::Verified => divisor.min(2),
            Self::Session => 1,
        };
        (cap / divisor).max(1)
    }
}

// Both signals require a signed device cookie and a server-authored record
// scoped to this network and user agent. They do not authenticate anything.
fn context(s: &State, h: &HeaderMap) -> Option<String> {
    let dev = risk::device(s, h)?;
    Some(risk::tag(
        s,
        "admission",
        &format!("{dev}|{}|{}", network(h), head(h, "user-agent")),
    ))
}
impl State {
    async fn remember_priority(&self, h: &HeaderMap, action: Option<&str>) {
        let Some(key) = context(self, h) else { return };
        let (kind, seconds) = match action {
            Some(action) => (format!("quota-proof-{action}"), 90u64),
            None => ("quota-known".into(), 6 * 3600),
        };
        // This hint is optional. Loss of the marker degrades to ordinary priority.
        let _ = self
            .redis
            .clone()
            .set_ex::<_, _, ()>(self.key(&kind, &key), 1, seconds)
            .await;
    }
    pub(crate) async fn remember_login_priority(&self, h: &HeaderMap) {
        self.remember_priority(h, None).await;
    }
}
struct Limit {
    key: String,
    cap: i64,
    reason: &'static str,
}
fn parent(net: &str) -> Option<String> {
    ipv6_parent(net).or_else(|| {
        let [a, b, c, _] = net.parse::<std::net::Ipv4Addr>().ok()?.octets();
        Some(format!("{a}.{b}.{c}.0/24"))
    })
}
impl Quota<'_> {
    async fn limited(
        &self,
        s: &State,
        bucket: &str,
        reason: &str,
        used: i64,
        cap: i64,
    ) -> Result<bool> {
        let code = format!("{bucket}:{}:{reason}", self.key);
        // One alert per 60s window per bounded reason, including sustained
        // network pressure. Never allocate a metric per network or device.
        let count = s.rate_exact("quota-denied", &code, i64::MAX, 60).await?;
        let threshold = if reason == "network" { 32 } else { 1 };
        if count == threshold {
            tracing::warn!(target:"dn7_id::capacity",event="quota_denied",bucket,kind=self.key,
                reason,used,cap,count,"request capacity constrained");
        }
        Ok(false)
    }

    async fn charge(&self, s: &State, h: &HeaderMap, session: bool, solved: bool) -> Result<bool> {
        let share = |cap: i64| if session { cap / 5 } else { cap - cap / 5 };
        let suffix = if session { "-reserved" } else { "" };
        let bucket = format!("{}{suffix}", self.bucket);
        let local = if self.bucket == "authz-total" {
            format!("authz{suffix}")
        } else {
            format!("{bucket}-{}", self.key)
        };
        let cap = share(self.total);
        let net = network(h);
        let mut limits = vec![Limit {
            key: s.key(&local, net),
            cap: share(self.per_network),
            reason: "network",
        }];
        if let Some(parent) = parent(net) {
            limits.push(Limit {
                key: s.key(&local, &parent),
                cap: 2 * share(self.per_network),
                reason: "network",
            });
        }
        let network_count = limits.len();
        if !session {
            // Independent operation budget within the existing shared ceiling.
            if let Some(op) = self.operation {
                limits.push(Limit {
                    key: s.key(&format!("{local}-purpose"), op),
                    cap: cap * 3 / 4,
                    reason: "purpose",
                });
            }
            for (kind, class) in [
                ("ordinary", Priority::Ordinary),
                ("unverified", Priority::Known),
            ] {
                limits.push(Limit {
                    key: s.key(&format!("{bucket}-{kind}"), self.key),
                    cap: class.ceiling(cap),
                    reason: kind,
                });
            }
        }
        let total_key = s.key(&bucket, self.key);
        let mut keys = vec![total_key.as_str()];
        keys.extend(limits.iter().map(|l| l.key.as_str()));
        let known_key;
        let proof_key;
        let hints = keys.len();
        if !session
            && !solved
            && let Some(ctx) = context(s, h)
        {
            let purpose = match (self.key, self.operation) {
                ("human" | "human-step", Some(op)) => op,
                ("end-session" | "browser-logout" | "browser-signout", _) | (_, Some("logout")) => {
                    "logout"
                }
                _ => "login",
            };
            known_key = s.key("quota-known", &ctx);
            proof_key = s.key(&format!("quota-proof-{purpose}"), &ctx);
            keys.extend([known_key.as_str(), proof_key.as_str()]);
        }
        let mut db = s.redis.clone();
        let values: Vec<Option<i64>> = redis::cmd("MGET").arg(&keys).query_async(&mut db).await?;
        let read = |idx: usize| values.get(idx).copied().flatten().unwrap_or_default();
        let used = read(0);
        let priority = if session {
            Priority::Session
        } else if solved || read(hints + 1) == 1 {
            Priority::Verified
        } else if read(hints) == 1 {
            Priority::Known
        } else {
            Priority::Ordinary
        };
        let ceiling = priority.ceiling(cap);
        if used >= ceiling {
            return self
                .limited(
                    s,
                    &bucket,
                    if used >= cap { "exhausted" } else { "headroom" },
                    used,
                    cap,
                )
                .await;
        }
        let pressure = used.saturating_mul(100) / cap;
        let net_cap = priority.network_cap(share(self.per_network), pressure);
        limits[0].cap = net_cap;
        if network_count > 1 {
            limits[1].cap = 2 * net_cap;
        }
        // Check the snapshot before allocating anything on a rejected request.
        // INCR inside MULTI rechecks every active limit under concurrency.
        let mut batch = redis::pipe();
        batch.atomic();
        let mut selected = Vec::new();
        for (index, limit) in limits.iter().enumerate() {
            if (priority == Priority::Verified && index >= network_count)
                || (priority == Priority::Known
                    && !matches!(limit.reason, "network" | "unverified"))
            {
                continue;
            }
            if read(index + 1) >= limit.cap {
                return self.limited(s, &bucket, limit.reason, used, cap).await;
            }
            batch
                .cmd("INCR")
                .arg(&limit.key)
                .cmd("EXPIRE")
                .arg(&limit.key)
                .arg(60)
                .arg("NX")
                .ignore();
            selected.push(limit);
        }
        let counts: Vec<i64> = batch.query_async(&mut db).await?;
        for (value, limit) in counts.into_iter().zip(selected) {
            if value > limit.cap {
                return self.limited(s, &bucket, limit.reason, used, cap).await;
            }
        }
        // Final atomic ceiling, independent of both observations and priority.
        let count = s.rate_exact(&bucket, self.key, i64::MAX, 60).await?;
        if count > cap {
            return self.limited(s, &bucket, "exhausted", count, cap).await;
        }
        if count == cap * 7 / 10 || count == cap * 9 / 10 || count == cap {
            tracing::warn!(target:"dn7_id::capacity",event="quota_pressure",bucket,kind=self.key,
                used=count,cap,percent=count*100/cap,"request capacity pressure");
        }
        Ok(true)
    }

    async fn admit(
        &self,
        s: &State,
        h: &HeaderMap,
        authenticated: Option<&session::Viewer>,
        solved: bool,
    ) -> Result<()> {
        if self.charge(s, h, false, solved).await? {
            return Ok(());
        }
        // Only a live session can consume the separate 20% reserve.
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
        self.charge(s, h, true, false)
            .await?
            .then_some(())
            .ok_or_else(slow)
    }
}

impl State {
    pub(crate) async fn authz_budget(&self, h: &HeaderMap) -> Result<()> {
        self.authz_step(h, "authorize").await
    }
    pub(crate) async fn authz_step(&self, h: &HeaderMap, step: &'static str) -> Result<()> {
        Quota {
            bucket: "authz-total",
            key: "all",
            total: 6000,
            per_network: 180,
            operation: Some(step),
        }
        .admit(self, h, None, false)
        .await
    }
    pub(crate) async fn human_budget(
        &self,
        h: &HeaderMap,
        kind: &'static str,
        action: &str,
        interactive: bool,
    ) -> Result<()> {
        if !matches!(action, "login" | "register" | "forgot" | "appeal") {
            return Err(crate::bad("验证用途无效"));
        }
        Quota {
            bucket: "guest-alloc",
            key: kind,
            total: 1200,
            per_network: 60,
            operation: Some(action),
        }
        .admit(self, h, None, interactive)
        .await?;
        if interactive {
            self.remember_priority(h, Some(action)).await;
        }
        Ok(())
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
            operation: None,
        }
        .admit(self, h, authenticated, false)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pressure_preserves_priority_order_and_shrinks_at_the_boundaries() {
        use Priority::*;
        for (pressure, expected) in [
            (0, 48),
            (49, 48),
            (50, 24),
            (69, 24),
            (70, 12),
            (79, 12),
            (80, 6),
            (100, 6),
        ] {
            let caps = [Ordinary, Known, Verified, Session].map(|p| p.network_cap(48, pressure));
            assert_eq!(caps[0], expected);
            assert!(caps.is_sorted() && caps[3] == 48);
        }
        assert_eq!(
            [Ordinary, Known, Verified].map(|p| p.ceiling(960)),
            [816, 892, 960]
        );
        assert_eq!(parent("192.0.2.16").as_deref(), Some("192.0.2.0/24"));
        assert_eq!(
            parent("2001:db8:1:2::/64").as_deref(),
            Some("2001:db8:1::/48")
        );
    }
}
