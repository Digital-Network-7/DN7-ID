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
    Session,
}

impl Priority {
    fn ceiling(self, cap: i64) -> i64 {
        match self {
            Self::Ordinary => cap * 85 / 100,
            Self::Known | Self::Session => cap,
        }
    }
    fn network_cap(self, cap: i64, pressure: i64) -> i64 {
        let divisor = match pressure {
            0..=49 => 1,
            50..=69 => 2,
            70..=79 => 4,
            _ => 8,
        };
        // Even a returning browser shares the original network and parent cap.
        let divisor = match self {
            Self::Ordinary => divisor,
            Self::Known => divisor.min(3),
            Self::Session => 1,
        };
        (cap / divisor).max(1)
    }
}

// A returning device requires a signed cookie plus a server record for this network and UA.
fn context(s: &State, h: &HeaderMap) -> Option<String> {
    let dev = risk::device(s, h)?;
    Some(risk::tag(
        s,
        "admission",
        &format!("{dev}|{}|{}", network(h), head(h, "user-agent")),
    ))
}
impl State {
    pub(crate) async fn remember_login_priority(&self, h: &HeaderMap) {
        if let Some(key) = context(self, h) {
            let _ = self
                .redis
                .clone()
                .set_ex::<_, _, ()>(self.key("quota-known", &key), 1, 6 * 3600)
                .await;
        }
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

    async fn charge(&self, s: &State, h: &HeaderMap, account: Option<i64>) -> Result<bool> {
        let session = account.is_some();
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
        if let Some(uid) = account {
            limits.push(Limit {
                key: s.key(&format!("{local}-user"), &uid.to_string()),
                cap: (cap / 50).max(6),
                reason: "user",
            });
        }
        if let Some(op) = self.operation {
            limits.push(Limit {
                key: s.key(&format!("{local}-purpose"), op),
                cap: cap * 3 / 4,
                reason: "purpose",
            });
        }
        let mut keys = vec![s.key(&bucket, self.key)];
        keys.extend(limits.iter_mut().map(|l| std::mem::take(&mut l.key)));
        let hints = keys.len();
        if !session && let Some(ctx) = context(s, h) {
            keys.push(s.key("quota-known", &ctx));
        }
        let per_network = share(self.per_network);
        let decide = move |values: &[Option<i64>]| {
            let read = |idx: usize| values.get(idx).copied().flatten().unwrap_or_default();
            let used = read(0);
            let priority = if session {
                Priority::Session
            } else if read(hints) == 1 {
                Priority::Known
            } else {
                Priority::Ordinary
            };
            if used >= priority.ceiling(cap) {
                return Err(if used >= cap { "exhausted" } else { "headroom" });
            }
            let pressure = used.saturating_mul(100) / cap;
            let net_cap = priority.network_cap(per_network, pressure);
            let mut selected = Vec::with_capacity(limits.len());
            for (index, limit) in limits.iter().enumerate() {
                let limit_cap = match limit.reason {
                    "network" => {
                        if index == 0 {
                            net_cap
                        } else {
                            2 * net_cap
                        }
                    }
                    _ => limit.cap,
                };
                if read(index + 1) >= limit_cap {
                    return Err(limit.reason);
                }
                selected.push(index + 1);
            }
            Ok(selected)
        };
        let count = match s
            .admissions
            .apply(self.key, session, net, keys, decide)
            .await?
        {
            super::admission::Outcome::Contended => return Ok(false),
            super::admission::Outcome::Limited(reason, used) => {
                return self.limited(s, &bucket, reason, used, cap).await;
            }
            super::admission::Outcome::Charged(count) => count,
        };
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
    ) -> Result<()> {
        if self.charge(s, h, None).await? {
            return Ok(());
        }
        // Only a live session can consume the separate 20% reserve.
        let id = if let Some(me) = authenticated {
            me.id
        } else {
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
                Ok(viewer) => viewer.id,
                Err(e) if e.0 == StatusCode::UNAUTHORIZED => return Err(slow()),
                Err(e) => return Err(e),
            }
        };
        self.charge(s, h, Some(id))
            .await?
            .then_some(())
            .ok_or_else(slow)
    }
}

impl State {
    // A cheap network-only guard before public lookups. Invalid inputs do
    // not spend global capacity or create a key per supplied request ID.
    pub(crate) async fn authz_input(&self, h: &HeaderMap) -> Result<()> {
        self.rate("authz-input", network(h), 720, 60)
            .await
            .map(|_| ())
    }
    // Call only after Basic, origin, client and payload checks. Shared egress
    // is not an identity. Separate logout capacity survives login bursts.
    pub(crate) async fn issuance_budget(&self, client: &str, logout: bool) -> Result<()> {
        use super::admission::Outcome;
        let (kind, cap, per) = if logout {
            ("app-logout", 600, 90)
        } else {
            ("app-login", 1800, 180)
        };
        let keys = vec![self.key("app-issuance", kind), self.key(kind, client)];
        let result = self
            .admissions
            .apply(kind, false, client, keys, move |counts| {
                if counts[1].unwrap_or_default() >= per {
                    return Err("client");
                }
                if counts[0].unwrap_or_default() >= cap {
                    return Err("exhausted");
                }
                Ok(vec![1])
            })
            .await?;
        match result {
            Outcome::Charged(count) => {
                if count == cap * 7 / 10 || count == cap * 9 / 10 || count == cap {
                    tracing::warn!(target:"dn7_id::capacity",event="quota_pressure",kind,used=count,cap,"application capacity pressure");
                }
                Ok(())
            }
            Outcome::Contended => Err(slow()),
            Outcome::Limited(reason, _) => {
                if self
                    .rate_exact(
                        "quota-denied",
                        &format!("app:{kind}:{reason}"),
                        i64::MAX,
                        60,
                    )
                    .await?
                    == 1
                {
                    tracing::warn!(target:"dn7_id::capacity",event="quota_denied",kind,reason,"application capacity constrained");
                }
                Err(slow())
            }
        }
    }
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
        .admit(self, h, None)
        .await
    }
    pub(crate) async fn human_budget(
        &self,
        h: &HeaderMap,
        kind: &'static str,
        action: &str,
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
            operation: None,
        }
        .admit(self, h, authenticated)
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
            let caps = [Ordinary, Known, Session].map(|p| p.network_cap(48, pressure));
            assert_eq!(caps[0], expected);
            assert!(caps.is_sorted() && caps[2] == 48);
        }
        assert_eq!([Ordinary, Known].map(|p| p.ceiling(960)), [816, 960]);
        assert_eq!(parent("192.0.2.16").as_deref(), Some("192.0.2.0/24"));
        assert_eq!(
            parent("2001:db8:1:2::/64").as_deref(),
            Some("2001:db8:1::/48")
        );
    }
}
