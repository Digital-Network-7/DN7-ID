use super::*;
use crate::verify::Keys;
use reqwest::{Client as Http, Method, RequestBuilder, StatusCode, redirect::Policy};
use serde::de::DeserializeOwned;
use std::{sync::Arc, time::Duration};
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Client(pub(crate) Arc<Inner>);
pub(crate) struct Inner {
    pub issuer: String,
    pub id: String,
    secret: Zeroizing<String>,
    pub callback: String,
    http: Http,
    pub keys: Keys,
    pub discovery: crate::discovery::Discovery,
}
fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    }
}
fn base(raw: &str) -> Result<Url> {
    let u = Url::parse(raw).map_err(|_| Error::Configuration)?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.host().is_none()
        || !(u.scheme() == "https" || u.scheme() == "http" && loopback(&u))
    {
        return Err(Error::Configuration);
    }
    Ok(u)
}

impl Client {
    /// Share the client across requests. Only public metadata and signing keys are cached.
    pub fn new(client_id: &str, secret: &str, callback: &str) -> Result<Self> {
        Self::build(ISSUER, client_id, secret, callback)
    }
    /// Explicitly opt into a loopback test issuer. Never take an issuer from a request.
    pub fn local(issuer: &str, client_id: &str, secret: &str, callback: &str) -> Result<Self> {
        let origin = base(issuer)?;
        if !loopback(&origin) || origin.origin().ascii_serialization() != issuer {
            return Err(Error::Configuration);
        }
        Self::build(issuer, client_id, secret, callback)
    }
    fn build(issuer: &str, id: &str, secret: &str, callback: &str) -> Result<Self> {
        let redirect = base(callback)?;
        if id.is_empty()
            || id.len() > 96
            || secret.is_empty()
            || secret.len() > 128
            || callback.len() > 2048
            || (issuer == ISSUER && redirect.scheme() != "https" && !loopback(&redirect))
        {
            return Err(Error::Configuration);
        }
        let http = Http::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .redirect(Policy::none())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(16)
            .user_agent(concat!("dn7-id-sdk/", env!("CARGO_PKG_VERSION")))
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| Error::Configuration)?;
        Ok(Self(Arc::new(Inner {
            issuer: issuer.into(),
            id: id.into(),
            secret: Zeroizing::new(secret.into()),
            callback: callback.into(),
            http,
            keys: Keys::default(),
            discovery: Default::default(),
        })))
    }
    pub fn client_id(&self) -> &str {
        &self.0.id
    }
    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }
    pub(crate) fn req(&self, method: Method, path: &str) -> RequestBuilder {
        self.0
            .http
            .request(method, format!("{}{path}", self.issuer()))
            .header("X-DN7-SDK", concat!("rust/", env!("CARGO_PKG_VERSION")))
    }
    pub(crate) async fn basic(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        self.discover().await?;
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        Ok(self
            .req(method, path)
            .basic_auth(encode(self.client_id()), Some(encode(&self.0.secret))))
    }
    pub(crate) async fn form<T: DeserializeOwned>(
        &self,
        path: &str,
        pairs: &[(&str, &str)],
        safe: bool,
    ) -> Result<T> {
        send(self.basic(Method::POST, path).await?.form(pairs), safe).await
    }
    pub(crate) async fn bearer(
        &self,
        path: &str,
        method: Method,
        t: &Session,
    ) -> Result<RequestBuilder> {
        self.bound(t)?;
        self.discover().await?;
        Ok(self.req(method, path).bearer_auth(&t.access_token))
    }
    pub(crate) fn bound(&self, t: &Session) -> Result<()> {
        if self.issuer() != t.issuer || self.client_id() != t.client_id {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}
async fn exchange(req: RequestBuilder) -> Result<(StatusCode, Vec<u8>)> {
    let mut response = req.send().await.map_err(|_| Error::Unavailable)?;
    let status = response.status();
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Err(Error::RateLimited);
    }
    if status.is_server_error() {
        return Err(Error::Unavailable);
    }
    if status.is_redirection() || response.headers().contains_key("x-dn7-mock") {
        return Err(Error::InvalidResponse);
    }
    let mut bytes = Vec::new();
    const MAX: usize = 2 * 1024 * 1024;
    if response.content_length().is_some_and(|n| n > MAX as u64) {
        return Err(Error::InvalidResponse);
    }
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
        if bytes.len().saturating_add(chunk.len()) > MAX {
            return Err(Error::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk)
    }
    Ok((status, bytes))
}

pub(crate) async fn send<T: DeserializeOwned>(req: RequestBuilder, safe: bool) -> Result<T> {
    let retry = if safe { req.try_clone() } else { None };
    let (status, body) = match exchange(req).await {
        Err(Error::Unavailable) if retry.is_some() => {
            tokio::time::sleep(Duration::from_millis(80)).await;
            exchange(retry.ok_or(Error::Unavailable)?).await?
        }
        r => r?,
    };
    if status.is_success() {
        return serde_json::from_slice(if body.is_empty() { b"null" } else { &body })
            .map_err(|_| Error::InvalidResponse);
    }
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    Err(match v["error"].as_str() {
        Some("invalid_grant") if v["dn7_reason"] == "access_denied" => Error::AccessDenied,
        Some("invalid_token" | "invalid_grant") => Error::Inactive,
        Some("invalid_client") => Error::InvalidClient,
        Some("insufficient_scope" | "access_denied" | "grant_access_denied") => Error::AccessDenied,
        Some("login_required" | "consent_required" | "interaction_required") => {
            Error::InteractionRequired
        }
        _ if status == StatusCode::FORBIDDEN => Error::AccessDenied,
        _ if status == StatusCode::BAD_REQUEST => Error::InvalidInput,
        _ => Error::InvalidResponse,
    })
}
