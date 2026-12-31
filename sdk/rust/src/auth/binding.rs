//! Server-side application browser binding for login and redirect transactions.
use super::*;

/// Keys are derived privately by the SDK, not taken from request parameters.
/// Use a shared store across replicas. Insert only if absent, with a TTL at
/// `pending.expires_at()`. Take must atomically read **and remove** one row.
/// Never log the record or include it in a browser response.
pub trait LoginStore: Sync {
    fn insert(&self, key: &str, pending: Pending) -> impl Future<Output = Result<bool>> + Send;
    fn take(&self, key: &str) -> impl Future<Output = Result<Option<Pending>>> + Send;
}

impl Client {
    fn login_key(&self, browser: &[u8; 32], frame: bool, locator: &str) -> Result<String> {
        if !opaque(locator) || *browser == [0; 32] {
            return Err(Error::InvalidProof);
        }
        let mut hash = Sha256::new();
        hash.update(b"dn7-id/login/v1");
        hash.update(browser);
        hash.update([frame as u8]);
        for part in [self.issuer(), self.client_id(), &self.0.callback, locator] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Ok(URL_SAFE_NO_PAD.encode(hash.finalize()))
    }

    /// Bind to a random server-side secret belonging to the initiating app
    /// browser session. Never accept the secret in a URL, header or form field.
    /// Validate the application Origin and CSRF token before calling this API.
    pub async fn bind_login(
        &self,
        store: &impl LoginStore,
        browser: &[u8; 32],
        p: Pending,
    ) -> Result<()> {
        p.check(self, false)?;
        let key = self.login_key(
            browser,
            p.request.is_some(),
            p.request.as_deref().unwrap_or(&p.state),
        )?;
        if !store.insert(&key, p).await? {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Resolve the original app cookie and validate CSRF before redeeming.
    pub async fn finish_bound_login(
        &self,
        store: &impl LoginStore,
        browser: &[u8; 32],
        request: &str,
        receipt: &str,
    ) -> Result<Session> {
        if !opaque(receipt) {
            return Err(Error::InvalidProof);
        }
        let key = self.login_key(browser, true, request)?;
        let p = store.take(&key).await?.ok_or(Error::InvalidProof)?;
        self.finish_login(p, request, receipt).await
    }

    /// Resolve the initiating app cookie and pass the unmodified callback query.
    pub async fn finish_bound_redirect(
        &self,
        store: &impl LoginStore,
        browser: &[u8; 32],
        query: &str,
    ) -> Result<Session> {
        let values = parse_query(query)?;
        if values.get("iss").map(|s| s.as_ref()) != Some(self.issuer()) {
            return Err(Error::InvalidProof);
        }
        let state = values.get("state").ok_or(Error::InvalidProof)?;
        let key = self.login_key(browser, false, state)?;
        let p = store.take(&key).await?.ok_or(Error::InvalidProof)?;
        self.complete_redirect(p, &values).await
    }
}
