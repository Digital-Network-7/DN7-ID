//! Storage-neutral refresh fencing. The application owns its opaque cookie,
//! CSRF validation, durable transactions and encryption at rest.
use super::*;

const MAX_SESSION: u64 = 30 * 86_400;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Active,
    Refreshing,
    Uncertain,
    SigningOut,
    SigningOutRefreshing,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Stored {
    revision: Uuid,
    logout_tag: Uuid,
    changed: u64,
    #[serde(default)]
    expires: Option<u64>,
    phase: Phase,
    session: Session,
}
impl Stored {
    /// Use `expiring` if your application has a shorter absolute deadline.
    /// The default record cannot outlive ID's maximum 30-day session length.
    pub fn new(session: Session) -> Self {
        Self::expiring(session, now().saturating_add(MAX_SESSION))
    }
    /// Absolute app expiry (Unix seconds). The storage TTL should match it.
    pub fn expiring(session: Session, deadline: u64) -> Self {
        let changed = now();
        Self {
            revision: Uuid::new_v4(),
            logout_tag: Uuid::new_v4(),
            changed,
            expires: Some(deadline.min(changed.saturating_add(MAX_SESSION))),
            phase: Phase::Active,
            session,
        }
    }
    pub fn expires_at(&self) -> u64 {
        // Legacy rows have no explicit deadline. Freeze this fallback on
        // first mutation so credential rotation never extends the record.
        self.expires
            .unwrap_or_else(|| self.changed.saturating_add(MAX_SESSION))
    }
    pub fn revision(&self) -> Uuid {
        self.revision
    }
    /// Random, non-authorizing marker for this app login. Return only this
    /// value to the app view. Keep the actual storage key and ID tokens private.
    pub fn logout_tag(&self) -> Uuid {
        self.logout_tag
    }
    pub fn sid(&self) -> Uuid {
        self.session.sid
    }
    pub fn pending_logout(&self) -> bool {
        matches!(self.phase, Phase::SigningOut | Phase::SigningOutRefreshing)
    }
    fn change(&self, phase: Phase) -> Self {
        let mut session = self.session.clone();
        if matches!(
            phase,
            Phase::Refreshing | Phase::Uncertain | Phase::SigningOutRefreshing
        ) {
            session.discard_refresh();
        }
        Self {
            phase,
            logout_tag: self.logout_tag,
            changed: now(),
            expires: Some(self.expires_at()),
            revision: Uuid::new_v4(),
            session,
        }
    }
}
/// Implement a *single atomic* compare and swap using the expected revision.
/// A missing record never matches an old revision. Login inserts under a new
/// random key, after consuming the application's browser-bound transaction.
pub trait Store: Sync {
    fn load(&self, key: &str) -> impl Future<Output = Result<Option<Stored>>> + Send;
    fn replace(
        &self,
        key: &str,
        expected: Uuid,
        next: Option<Stored>,
    ) -> impl Future<Output = Result<bool>> + Send;
}

#[derive(Serialize, Deserialize)]
pub struct PendingLogout {
    transaction: Pending,
    revision: Uuid,
}
pub struct Signout {
    pub descriptor: serde_json::Value,
    pub pending: PendingLogout,
}

/// Only the URL is sent to the browser. Keep pending state in the app backend.
pub struct HostedSignout {
    pub url: String,
    pub pending: PendingFallback,
}

#[derive(Serialize, Deserialize)]
pub struct PendingFallback {
    callback: LogoutState,
    revision: Uuid,
    logout_tag: Uuid,
    sid: Uuid,
    expires: u64,
}
impl PendingFallback {
    pub fn state(&self) -> &str {
        self.callback.state()
    }
    pub fn expires_at(&self) -> u64 {
        self.expires.min(self.callback.expires_at())
    }
}

impl Error {
    fn definitely_not_rotated(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::InvalidClient | Self::AccessDenied
        )
    }
}

impl Client {
    /// Lazy cleanup or a host-scheduled sweep. CAS protects a fresh login.
    /// Use native storage TTLs for abandoned rows that may never be read again.
    pub async fn cleanup_expired(&self, store: &impl Store, key: &str) -> Result<bool> {
        let Some(row) = store.load(key).await? else {
            return Ok(false);
        };
        self.bound(&row.session)?;
        if row.expires_at() > now() {
            return Ok(false);
        }
        store.replace(key, row.revision, None).await
    }
    async fn live_record(&self, store: &impl Store, key: &str) -> Result<Stored> {
        let row = store.load(key).await?.ok_or(Error::Inactive)?;
        self.bound(&row.session)?;
        if row.expires_at() <= now() {
            return Err(if store.replace(key, row.revision, None).await? {
                Error::Inactive
            } else {
                Error::Conflict
            });
        }
        Ok(row)
    }
    /// Obtain the current credential for a request, refreshing near expiry.
    /// Follow with `request(...).identity()` before granting any access.
    pub async fn managed(&self, store: &impl Store, key: &str) -> Result<Session> {
        for _ in 0..12 {
            let old = self.live_record(store, key).await?;
            match old.phase {
                Phase::SigningOut | Phase::SigningOutRefreshing => return Err(Error::Inactive),
                Phase::Refreshing if now().saturating_sub(old.changed) < 15 => {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    continue;
                }
                Phase::Refreshing | Phase::Uncertain => {
                    // Ambiguous refresh delivery must not consume an old
                    // refresh credential twice. An unexpired access token
                    // may still be checked live for the remaining lifetime.
                    if old.session.exp > now() {
                        return Ok(old.session);
                    }
                    return Err(Error::Uncertain);
                }
                Phase::Active => (),
            }
            if !old.session.renewable() && old.session.exp <= now() {
                return Err(Error::Inactive);
            }
            if old.session.exp > now() + 45 || !old.session.renewable() {
                return Ok(old.session);
            }
            // A failed discovery preflight consumes no refresh credential.
            self.discover().await?;
            let lease = old.change(Phase::Refreshing);
            let revision = lease.revision;
            if !store.replace(key, old.revision, Some(lease)).await? {
                continue;
            }
            match self.refresh(old.session.clone()).await {
                Ok(updated) => {
                    let mut next = old.change(Phase::Active);
                    next.session = updated.clone();
                    if next.expires_at() <= now() {
                        let removed = store.replace(key, revision, None).await?;
                        let _ = self.revoke(&updated).await;
                        return Err(if removed {
                            Error::Inactive
                        } else {
                            Error::Conflict
                        });
                    }
                    if store.replace(key, revision, Some(next)).await? {
                        return Ok(updated);
                    }
                    // A concurrent sign-out or administrative revocation won.
                    let _ = self.revoke(&updated).await;
                    return Err(Error::Conflict);
                }
                Err(error) => {
                    let next = match error {
                        Error::Inactive => None,
                        e if e.definitely_not_rotated() => Some(old.change(Phase::Active)),
                        _ => Some(old.change(Phase::Uncertain)),
                    };
                    store.replace(key, revision, next).await?;
                    return Err(error);
                }
            }
        }
        Err(Error::Conflict)
    }

    /// This tag is an app-generated equality guard, independent of the
    /// browser cookie, ID session and CSRF token. Never look a session up by it.
    /// Bind it to the view *before* displaying confirmation. A retry may be
    /// the first request to reach the server, but must target that same login.
    pub async fn suspend_logout(
        &self,
        store: &impl Store,
        key: &str,
        logout_tag: Uuid,
        retry: bool,
    ) -> Result<Signout> {
        let (mut suspended, source) = self.fence_logout(store, key, logout_tag, retry).await?;
        if let Some(source) = source {
            let revision = suspended.revision;
            let mut next = suspended.change(Phase::SigningOut);
            let mut failure = None;
            match self.refresh(source.clone()).await {
                Ok(rotated) => next.session = rotated,
                // A signed hint can still confirm an already-ended session.
                Err(Error::Inactive) => (),
                Err(e) => {
                    // Only explicit pre-rotation refusals allow later reuse.
                    if e.definitely_not_rotated() {
                        next.session = source;
                    }
                    failure = Some(e);
                }
            }
            if !store.replace(key, revision, Some(next.clone())).await? {
                if failure.is_none() && next.session.renewable() {
                    let _ = self.revoke(&next.session).await;
                }
                return Err(Error::Conflict);
            }
            if let Some(e) = failure {
                return Err(e);
            }
            suspended = next;
        }
        let start = self.start_logout(&suspended.session, Ui::Custom).await?;
        Ok(Signout {
            descriptor: start.descriptor,
            pending: PendingLogout {
                transaction: start.pending,
                revision: suspended.revision,
            },
        })
    }

    async fn fence_logout(
        &self,
        store: &impl Store,
        key: &str,
        tag: Uuid,
        retry: bool,
    ) -> Result<(Stored, Option<Session>)> {
        for _ in 0..20 {
            let old = self.live_record(store, key).await?;
            if tag.is_nil() || tag != old.logout_tag() {
                return Err(Error::SessionChanged);
            }
            if old.pending_logout() && !retry {
                return Err(Error::Conflict);
            }
            if matches!(old.phase, Phase::Refreshing | Phase::SigningOutRefreshing)
                && now().saturating_sub(old.changed) < 15
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
            let renew = matches!(old.phase, Phase::Active | Phase::SigningOut)
                && old.session.exp <= now() + 15
                && old.session.renewable();
            if renew {
                self.discover().await?;
            }
            let mut next = old.change(if renew {
                Phase::SigningOutRefreshing
            } else {
                Phase::SigningOut
            });
            // A crashed lease or lost refresh reply cannot authorize a
            // second use of the old credential, even on another retry.
            if !matches!(old.phase, Phase::Active | Phase::SigningOut) {
                next.session.discard_refresh();
            }
            if store.replace(key, old.revision, Some(next.clone())).await? {
                return Ok((next, renew.then_some(old.session)));
            }
        }
        Err(Error::Conflict)
    }
    /// Explicitly switch a paused sign-out to ID's official confirmation page.
    /// Initiate via CSRF-protected POST with the original view's logout tag.
    /// Never restore access or re-use a possibly consumed refresh token.
    pub async fn fallback_logout(
        &self,
        store: &impl Store,
        key: &str,
        logout_tag: Uuid,
        registered_callback: &str,
    ) -> Result<HostedSignout> {
        let row = self.live_record(store, key).await?;
        if logout_tag.is_nil() || row.logout_tag() != logout_tag {
            return Err(Error::SessionChanged);
        }
        if !row.pending_logout()
            || (row.phase == Phase::SigningOutRefreshing && now().saturating_sub(row.changed) < 15)
        {
            return Err(Error::Conflict);
        }
        let hosted = self
            .end_session_ticket(&row.session, registered_callback)
            .await?;
        let next = row.change(Phase::SigningOut);
        let pending = PendingFallback {
            callback: hosted.pending,
            revision: next.revision,
            logout_tag,
            sid: row.sid(),
            expires: row.expires_at(),
        };
        if pending.expires_at() <= now() || !store.replace(key, row.revision, Some(next)).await? {
            return Err(Error::Conflict);
        }
        Ok(HostedSignout {
            url: hosted.url,
            pending,
        })
    }

    /// Consume the browser-bound callback once before calling this method.
    /// Only the suspended revision may be removed. Never clear another login.
    pub async fn complete_fallback_logout(
        &self,
        store: &impl Store,
        key: &str,
        pending: PendingFallback,
        raw_query: &str,
    ) -> Result<()> {
        if pending.expires_at() <= now() {
            return Err(Error::InvalidProof);
        }
        pending.callback.verify_query(raw_query)?;
        // Avoid even lazy expiration of a different login on a delayed callback.
        let row = store.load(key).await?.ok_or(Error::Conflict)?;
        self.bound(&row.session)?;
        if row.phase != Phase::SigningOut
            || row.revision != pending.revision
            || row.logout_tag() != pending.logout_tag
            || row.sid() != pending.sid
            || !store.replace(key, pending.revision, None).await?
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub async fn complete_logout(
        &self,
        store: &impl Store,
        key: &str,
        p: PendingLogout,
        request: &str,
        receipt: &str,
    ) -> Result<LogoutReason> {
        let result = self.finish_logout(p.transaction, request, receipt).await?;
        if !store.replace(key, p.revision, None).await? {
            return Err(Error::Conflict);
        }
        Ok(result)
    }
}
