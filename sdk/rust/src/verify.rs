use super::*;
use crate::http::send;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm},
};
use reqwest::Method;
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, RwLock};
type Cache = Option<(Instant, Arc<JwkSet>)>;

#[derive(Default)]
pub(crate) struct Keys {
    current: RwLock<Cache>,
    update: Mutex<Option<(Instant, Result<()>)>>,
}
fn lookup(cache: &Cache, kid: &str) -> Option<Arc<JwkSet>> {
    let (stamp, keys) = cache.as_ref()?;
    (stamp.elapsed() < Duration::from_secs(300) && keys.find(kid).is_some()).then(|| keys.clone())
}
#[derive(Deserialize)]
pub(crate) struct LoginClaims {
    pub sid: Uuid,
    pub sub: String,
    pub auth_time: u64,
    pub nonce: String,
}
#[derive(Deserialize)]
pub struct LogoutNotice {
    pub sid: Uuid,
    pub sub: String,
    pub jti: Uuid,
    pub exp: u64,
}
impl Client {
    async fn keys(&self, kid: &str) -> Result<Arc<JwkSet>> {
        let cache = &self.0.keys;
        if let Some(keys) = lookup(&*cache.current.read().await, kid) {
            return Ok(keys);
        }
        let mut gate = cache.update.lock().await;
        if let Some(keys) = lookup(&*cache.current.read().await, kid) {
            return Ok(keys);
        }
        if let Some((last, outcome)) = *gate
            && last.elapsed() < Duration::from_secs(5)
        {
            // A successful fetch with an unknown kid is different from no reliable answer.
            outcome?;
            return Err(Error::InvalidProof);
        }
        let result = self.fetch_keys().await;
        let at = Instant::now();
        if let Ok(keys) = &result {
            *cache.current.write().await = Some((at, keys.clone()));
        }
        *gate = Some((at, result.as_ref().map(|_| ()).map_err(|e| *e)));
        result
    }
    async fn fetch_keys(&self) -> Result<Arc<JwkSet>> {
        let keys: JwkSet = send(self.req(Method::GET, "/oauth/jwks"), true)
            .await
            .map_err(|_| Error::Unavailable)?;
        if keys.keys.is_empty() || keys.keys.len() > 32 {
            return Err(Error::Unavailable);
        }
        Ok(Arc::new(keys))
    }
    /// Invalidate the key cache for this client and all its clones, including
    /// the refresh cooldown. Call from a trusted operational path on each instance.
    pub async fn clear_jwks_cache(&self) {
        let mut gate = self.0.keys.update.lock().await;
        *self.0.keys.current.write().await = None;
        *gate = None;
    }
    async fn jwt(&self, raw: &str, typ: &str, lifetime: u64) -> Result<Value> {
        if raw.len() > 16384 {
            return Err(Error::InvalidProof);
        }
        let header = decode_header(raw).map_err(|_| Error::InvalidProof)?;
        if header.alg != Algorithm::RS256 || header.typ.as_deref() != Some(typ) {
            return Err(Error::InvalidProof);
        }
        let kid = header
            .kid
            .filter(|v| !v.is_empty() && v.len() <= 128)
            .ok_or(Error::InvalidProof)?;
        self.discover().await?;
        let keys = self.keys(&kid).await?;
        let jwk = keys.find(&kid).ok_or(Error::InvalidProof)?;
        if !matches!(jwk.algorithm, AlgorithmParameters::RSA(_))
            || jwk
                .common
                .key_algorithm
                .is_some_and(|alg| alg != KeyAlgorithm::RS256)
        {
            return Err(Error::InvalidProof);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| Error::InvalidProof)?;
        let mut checks = Validation::new(Algorithm::RS256);
        checks.leeway = 0;
        checks.validate_nbf = true;
        checks.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
        checks.set_issuer(&[self.issuer()]);
        checks.set_audience(&[self.client_id()]);
        let token = raw.to_owned();
        let c = tokio::task::spawn_blocking(move || decode::<Value>(&token, &key, &checks))
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(|_| Error::InvalidProof)?
            .claims;
        let iat = c["iat"].as_u64().ok_or(Error::InvalidProof)?;
        let exp = c["exp"].as_u64().ok_or(Error::InvalidProof)?;
        if c["aud"] != self.client_id()
            || c["iss"] != self.issuer()
            || iat > now() + 30
            || exp <= now()
            || exp <= iat
            || exp - iat > lifetime
        {
            return Err(Error::InvalidProof);
        }
        subject(c["sub"].as_str().ok_or(Error::InvalidProof)?)?;
        Ok(c)
    }
    pub(crate) async fn verify_login(&self, jwt: &str, nonce: &str) -> Result<LoginClaims> {
        let c = self.jwt(jwt, "JWT", 300).await?;
        let claims: LoginClaims = serde_json::from_value(c).map_err(|_| Error::InvalidProof)?;
        if !same(&claims.nonce, nonce) || claims.auth_time > now() + 30 || claims.sid.is_nil() {
            return Err(Error::InvalidProof);
        }
        Ok(claims)
    }
    /// Use an idempotent inbox keyed by jti before clearing the matching sid.
    pub async fn verify_logout(&self, jwt: &str) -> Result<LogoutNotice> {
        let c = self.jwt(jwt, "logout+jwt", 120).await?;
        if c.get("nonce").is_some()
            || !c["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object()
        {
            return Err(Error::InvalidProof);
        }
        let notice: LogoutNotice = serde_json::from_value(c).map_err(|_| Error::InvalidProof)?;
        if notice.sid.is_nil() || notice.jti.is_nil() {
            return Err(Error::InvalidProof);
        }
        Ok(notice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_failed_refresh_with_a_prior_cache_stays_unavailable_during_cooldown() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", server.local_addr().unwrap());
        let client = Client::local(&issuer, "test", "fixture", "https://drive.dn7.cn/cb").unwrap();
        let keys = JwkSet { keys: vec![] };
        *client.0.keys.current.write().await =
            Some((Instant::now() - Duration::from_secs(301), Arc::new(keys)));
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = server.accept().await.unwrap();
                let mut data = [0u8; 4096];
                let n = stream.read(&mut data).await.unwrap();
                assert!(data[..n].starts_with(b"GET /oauth/jwks "));
                stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        });
        assert_eq!(client.keys("new").await.err(), Some(Error::Unavailable));
        task.await.unwrap();
        assert_eq!(client.keys("new").await.err(), Some(Error::Unavailable));
        client.clone().clear_jwks_cache().await;
        assert!(client.0.keys.current.read().await.is_none());
        assert!(client.0.keys.update.lock().await.is_none());
    }
}
