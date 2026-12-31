//! Storage-neutral refresh fencing. The application owns its opaque cookie,
//! CSRF validation, durable transactions and encryption at rest.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Active,
    Refreshing,
    Uncertain,
    SigningOut,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Stored {
    revision: Uuid,
    changed: u64,
    phase: Phase,
    session: Session,
}
impl Stored {
    pub fn new(session: Session) -> Self {
        Self {
            revision: Uuid::new_v4(),
            changed: now(),
            phase: Phase::Active,
            session,
        }
    }
    pub fn revision(&self) -> Uuid {
        self.revision
    }
    pub fn sid(&self) -> Uuid {
        self.session.sid
    }
    pub fn pending_logout(&self) -> bool {
        self.phase == Phase::SigningOut
    }
    fn change(&self, phase: Phase) -> Self {
        Self {
            phase,
            changed: now(),
            revision: Uuid::new_v4(),
            session: self.session.clone(),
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

impl Client {
    /// Obtain the current credential for a request, refreshing near expiry.
    /// Follow with `request(...).identity()` before granting any access.
    pub async fn managed(&self, store: &impl Store, key: &str) -> Result<Session> {
        for _ in 0..12 {
            let old = store.load(key).await?.ok_or(Error::Inactive)?;
            self.bound(&old.session)?;
            match old.phase {
                Phase::SigningOut => return Err(Error::Inactive),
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
            if old.session.exp > now() + 45 || !old.session.renewable() {
                return Ok(old.session);
            }
            let lease = old.change(Phase::Refreshing);
            let revision = lease.revision;
            if !store.replace(key, old.revision, Some(lease)).await? {
                continue;
            }
            match self.refresh(old.session.clone()).await {
                Ok(updated) => {
                    if store
                        .replace(key, revision, Some(Stored::new(updated.clone())))
                        .await?
                    {
                        return Ok(updated);
                    }
                    // A concurrent sign-out or administrative revocation won.
                    let _ = self.revoke(&updated).await;
                    return Err(Error::Conflict);
                }
                Err(error) => {
                    let next = match error {
                        Error::Inactive => None,
                        Error::RateLimited | Error::InvalidClient | Error::AccessDenied => {
                            Some(old.change(Phase::Active))
                        }
                        _ => Some(old.change(Phase::Uncertain)),
                    };
                    store.replace(key, revision, next).await?;
                    return Err(error);
                }
            }
        }
        Err(Error::Conflict)
    }

    /// Call only after checking the user's intent and the app's CSRF token.
    /// Retry must be bound to the same pending server record, not the current
    /// browser's (possibly new) login.
    pub async fn suspend_logout(
        &self,
        store: &impl Store,
        key: &str,
        retry: bool,
    ) -> Result<Signout> {
        let old = store.load(key).await?.ok_or(Error::Inactive)?;
        self.bound(&old.session)?;
        if old.pending_logout() != retry || old.phase == Phase::Refreshing {
            return Err(Error::Conflict);
        }
        let mut suspended = old.change(Phase::SigningOut);
        // Fence the old refresh credential *before* doing network I/O. Even
        // a crash after ID rotation cannot turn a retry into a replay.
        let renew = old.phase != Phase::Uncertain
            && old.session.exp <= now() + 15
            && old.session.renewable();
        if renew {
            suspended.session.discard_refresh();
        }
        let mut revision = suspended.revision;
        if !store
            .replace(key, old.revision, Some(suspended.clone()))
            .await?
        {
            return Err(Error::Conflict);
        }
        if renew {
            match self.refresh(old.session.clone()).await {
                Ok(rotated) => {
                    suspended.session = rotated;
                    suspended.revision = Uuid::new_v4();
                    if !store
                        .replace(key, revision, Some(suspended.clone()))
                        .await?
                    {
                        let _ = self.revoke(&suspended.session).await;
                        return Err(Error::Conflict);
                    }
                    revision = suspended.revision;
                }
                // ID may already have ended this session. In that case a
                // signed hint can still retrieve an already-ended receipt.
                Err(Error::Inactive) => (),
                Err(error) => return Err(error),
            }
        }
        let start = self.start_logout(&suspended.session, Ui::Custom).await?;
        Ok(Signout {
            descriptor: start.descriptor,
            pending: PendingLogout {
                transaction: start.pending,
                revision,
            },
        })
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
