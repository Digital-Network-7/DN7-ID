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
    update: Mutex<Option<Instant>>,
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
        if gate.is_some_and(|last| last.elapsed() < Duration::from_secs(5)) {
            return Err(if cache.current.read().await.is_some() {
                Error::InvalidProof
            } else {
                Error::Unavailable
            });
        }
        *gate = Some(Instant::now());
        let keys: JwkSet = send(self.req(Method::GET, "/oauth/jwks"), true).await?;
        if keys.keys.is_empty() || keys.keys.len() > 32 {
            return Err(Error::InvalidResponse);
        }
        let keys = Arc::new(keys);
        *cache.current.write().await = Some((Instant::now(), keys.clone()));
        Ok(keys)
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
