//! Pin the internal provider contract. Never consume a URL from metadata.
use super::*;
use crate::http::send;
use reqwest::Method;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Default)]
pub(crate) struct Discovery(Mutex<Option<(Instant, Result<()>)>>);

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    introspection_endpoint: String,
    revocation_endpoint: String,
    end_session_endpoint: String,
    response_types_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
    authorization_response_iss_parameter_supported: bool,
    backchannel_logout_supported: bool,
    backchannel_logout_session_supported: bool,
}
impl Metadata {
    fn matches(&self, issuer: &str) -> bool {
        let supported = |values: &[String], required: &str| values.iter().any(|v| v == required);
        self.issuer == issuer
            && [
                (&self.authorization_endpoint, "/oauth/authorize"),
                (&self.token_endpoint, "/oauth/token"),
                (&self.userinfo_endpoint, "/oauth/userinfo"),
                (&self.jwks_uri, "/oauth/jwks"),
                (&self.introspection_endpoint, "/oauth/introspect"),
                (&self.revocation_endpoint, "/oauth/revoke"),
                (&self.end_session_endpoint, "/logout"),
            ]
            .iter()
            .all(|(url, suffix)| url.strip_prefix(issuer) == Some(*suffix))
            && supported(&self.response_types_supported, "code")
            && supported(&self.grant_types_supported, "authorization_code")
            && supported(&self.grant_types_supported, "refresh_token")
            && supported(&self.id_token_signing_alg_values_supported, "RS256")
            && supported(&self.code_challenge_methods_supported, "S256")
            && supported(
                &self.token_endpoint_auth_methods_supported,
                "client_secret_basic",
            )
            && self.authorization_response_iss_parameter_supported
            && self.backchannel_logout_supported
            && self.backchannel_logout_session_supported
    }
}

impl Client {
    /// Optional startup check. Authenticated requests perform this automatically.
    /// Clones share one in-flight fetch, five minutes of success or five seconds of failure.
    pub async fn discover(&self) -> Result<()> {
        let mut cache = self.0.discovery.0.lock().await;
        if let Some((at, result)) = *cache {
            let ttl = if result.is_ok() { 300 } else { 5 };
            if at.elapsed() < Duration::from_secs(ttl) {
                return result;
            }
        }
        let req = self.req(Method::GET, "/.well-known/openid-configuration");
        let result = match send::<Metadata>(req, true).await {
            Ok(document) if document.matches(self.issuer()) => Ok(()),
            _ => Err(Error::Unavailable),
        };
        *cache = Some((Instant::now(), result));
        result
    }
}
