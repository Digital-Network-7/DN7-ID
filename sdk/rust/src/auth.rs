use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use reqwest::Method;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;
mod binding;
mod ticket;
pub use binding::LoginStore;

type Query<'a> = std::collections::HashMap<std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>>;
fn parse_query(raw: &str) -> Result<Query<'_>> {
    if raw.len() > 8192 {
        return Err(Error::InvalidInput);
    }
    let mut values = Query::new();
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        if values.insert(key, value).is_some() {
            return Err(Error::InvalidProof);
        }
    }
    Ok(values)
}

pub(crate) fn random() -> String {
    let mut data = [0; 32];
    OsRng.fill_bytes(&mut data);
    URL_SAFE_NO_PAD.encode(data)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Email,
    Registered,
    ProfileWrite,
    ContactsRead,
}
impl Scope {
    pub fn name(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Registered => "registered",
            Self::ProfileWrite => "profile.write",
            Self::ContactsRead => "contacts.read",
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub enum Screen {
    Login,
    Signup,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ui {
    Frame,
    Custom,
}
impl Ui {
    fn name(self) -> &'static str {
        match self {
            Self::Frame => "frame",
            Self::Custom => "custom",
        }
    }
}

/// Store privately in a short-lived, single-use, browser-bound server record.
#[derive(Serialize, Deserialize)]
pub struct Pending {
    app: String,
    issuer: String,
    callback: String,
    expires: u64,
    state: String,
    nonce: String,
    verifier: String,
    request: Option<String>,
    logout: bool,
}
impl Pending {
    pub fn state(&self) -> &str {
        &self.state
    }
    pub fn expires_at(&self) -> u64 {
        self.expires
    }
    fn check(&self, client: &Client, logout: bool) -> Result<()> {
        if self.logout != logout
            || self.app != client.client_id()
            || self.issuer != client.issuer()
            || self.callback != client.0.callback
            || now() >= self.expires
        {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}
pub struct Authorization {
    pub url: String,
    pub pending: Pending,
}
pub struct BrowserStart {
    /// Only this value may be returned to the browser.
    pub descriptor: Value,
    pub pending: Pending,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogoutReason {
    SignedOut,
    AlreadyEnded,
    SessionChanged,
}
#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    token_type: String,
    scope: String,
    expires_in: u64,
}
impl Tokens {
    fn validate(&self) -> Result<()> {
        if self.token_type != "Bearer"
            || !opaque(&self.access_token)
            || self.refresh_token.as_deref().is_some_and(|v| !opaque(v))
            || !(1..=900).contains(&self.expires_in)
            || !self.scope.split_ascii_whitespace().any(|v| v == "openid")
        {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
}
/// Server storage only. Do not expose to an HTTP response, logs or client-side state.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) access_token: String,
    refresh_token: Option<String>,
    id_token: String,
    pub(crate) exp: u64,
    pub(crate) sid: Uuid,
    pub(crate) sub: String,
    pub(crate) scope: String,
    auth_time: u64,
}
impl Session {
    pub(crate) fn discard_refresh(&mut self) {
        self.refresh_token = None;
    }
    pub fn user_id(&self) -> Result<i64> {
        subject(&self.sub)
    }
    pub fn sid(&self) -> Uuid {
        self.sid
    }
    pub fn expires_at(&self) -> u64 {
        self.exp
    }
    pub fn authenticated_at(&self) -> u64 {
        self.auth_time
    }
    pub fn has(&self, scope: Scope) -> bool {
        self.scope
            .split_ascii_whitespace()
            .any(|v| v == scope.name())
    }
    pub fn renewable(&self) -> bool {
        self.refresh_token.is_some()
    }
}

impl Client {
    fn pending(&self, logout: bool) -> Pending {
        Pending {
            app: self.client_id().into(),
            issuer: self.issuer().into(),
            callback: self.0.callback.clone(),
            expires: now() + 600,
            state: random(),
            nonce: random(),
            verifier: random(),
            request: None,
            logout,
        }
    }
    fn pairs(&self, p: &Pending, scopes: &[Scope], screen: Screen) -> Vec<(&'static str, String)> {
        let mut names = vec!["openid"];
        for s in scopes {
            if !names.contains(&s.name()) {
                names.push(s.name())
            }
        }
        vec![
            ("redirect_uri", p.callback.clone()),
            ("response_type", "code".into()),
            ("state", p.state.clone()),
            ("nonce", p.nonce.clone()),
            ("code_challenge_method", "S256".into()),
            (
                "code_challenge",
                URL_SAFE_NO_PAD.encode(Sha256::digest(p.verifier.as_bytes())),
            ),
            ("scope", names.join(" ")),
            (
                "screen_hint",
                match screen {
                    Screen::Login => "login",
                    Screen::Signup => "signup",
                }
                .into(),
            ),
        ]
    }
    /// Official top-level fallback. Use the hosted SDK for browser-side operations.
    pub fn authorization(&self, scopes: &[Scope], screen: Screen) -> Result<Authorization> {
        let p = self.pending(false);
        let mut url = Url::parse(&format!("{}/oauth/authorize", self.issuer()))
            .map_err(|_| Error::Configuration)?;
        url.query_pairs_mut()
            .append_pair("client_id", self.client_id())
            .extend_pairs(self.pairs(&p, scopes, screen));
        Ok(Authorization {
            url: url.into(),
            pending: p,
        })
    }
    /// Supply the unmodified query string. The host must atomically consume
    /// the browser-bound Pending before exchanging the code.
    pub async fn finish_redirect(&self, p: Pending, query: &str) -> Result<Session> {
        self.complete_redirect(p, &parse_query(query)?).await
    }
    async fn complete_redirect(&self, p: Pending, values: &Query<'_>) -> Result<Session> {
        p.check(self, false)?;
        if p.request.is_some() {
            return Err(Error::InvalidInput);
        }
        let get = |key: &str| values.get(key).map(|v| v.as_ref()).unwrap_or("");
        if !same(get("state"), &p.state) || get("iss") != self.issuer() {
            return Err(Error::InvalidProof);
        }
        if values.contains_key("error") {
            if values.contains_key("code") {
                return Err(Error::InvalidProof);
            }
            return Err(if get("error") == "access_denied" {
                Error::AccessDenied
            } else {
                Error::InteractionRequired
            });
        }
        self.exchange(p, get("code")).await
    }
    pub async fn start_login(
        &self,
        ui: Ui,
        scopes: &[Scope],
        screen: Screen,
        watch: bool,
    ) -> Result<BrowserStart> {
        if ui == Ui::Custom && watch {
            return Err(Error::InvalidInput);
        }
        let p = self.pending(false);
        let mut pairs = self.pairs(&p, scopes, screen);
        pairs.extend([("action", "login".into()), ("ui", ui.name().into())]);
        if watch {
            pairs.push(("dn7_watch", "true".into()))
        }
        self.start(p, ui, pairs).await
    }
    fn check_logout(&self, session: &Session) -> Result<()> {
        self.bound(session)?;
        if !session
            .scope
            .split_ascii_whitespace()
            .any(|v| v == "logout")
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
    /// Require explicit confirmation and mark the local session pending first.
    pub async fn start_logout(&self, session: &Session, ui: Ui) -> Result<BrowserStart> {
        self.check_logout(session)?;
        let p = self.pending(true);
        let mut pairs = vec![
            ("action", "logout".into()),
            ("ui", ui.name().into()),
            ("redirect_uri", p.callback.clone()),
            ("token", session.access_token.clone()),
        ];
        if ui == Ui::Custom {
            pairs.push(("id_token_hint", session.id_token.clone()))
        }
        self.start(p, ui, pairs).await
    }
    async fn start(
        &self,
        mut p: Pending,
        ui: Ui,
        pairs: Vec<(&str, String)>,
    ) -> Result<BrowserStart> {
        let form = pairs
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect::<Vec<_>>();
        let value: Value = self.form("/api/v1/app/browser", &form, false).await?;
        let action = if p.logout { "logout" } else { "login" };
        let request = field(&value, "request")?;
        let origin = Url::parse(&p.callback)
            .map_err(|_| Error::Configuration)?
            .origin()
            .ascii_serialization();
        if !opaque(request) || value["origin"] != origin || value["action"] != action {
            return Err(Error::InvalidProof);
        }
        let seconds = if p.logout && ui == Ui::Custom {
            60
        } else {
            300
        };
        let mut descriptor = serde_json::json!({"request":request,"origin":origin,"action":action});
        if ui == Ui::Custom {
            let debug = value["debug"].as_bool().ok_or(Error::InvalidResponse)?;
            if value["ui"] != "custom" || p.logout && debug {
                return Err(Error::InvalidResponse);
            }
            descriptor["debug"] = debug.into();
            descriptor["ui"] = "custom".into();
            descriptor["expires_in"] = seconds.into()
        } else {
            let frame = format!("{}/embed/{action}?request={request}", self.issuer());
            if value["frame"] != frame {
                return Err(Error::InvalidResponse);
            }
            descriptor["frame"] = frame.into();
        }
        p.request = Some(request.into());
        p.expires = now() + seconds;
        Ok(BrowserStart {
            descriptor,
            pending: p,
        })
    }
    async fn result(
        &self,
        p: &Pending,
        request: &str,
        receipt: &str,
        logout: bool,
    ) -> Result<Value> {
        p.check(self, logout)?;
        if !opaque(request)
            || !opaque(receipt)
            || !same(p.request.as_deref().ok_or(Error::InvalidInput)?, request)
        {
            return Err(Error::InvalidProof);
        }
        self.form(
            "/api/v1/app/browser/result",
            &[("request", request), ("receipt", receipt)],
            false,
        )
        .await
    }
    pub async fn finish_login(&self, p: Pending, request: &str, receipt: &str) -> Result<Session> {
        let data = self.result(&p, request, receipt, false).await?;
        if data["action"] != "login"
            || data["iss"] != self.issuer()
            || !same(field(&data, "state")?, &p.state)
        {
            return Err(Error::InvalidProof);
        }
        self.exchange(p, field(&data, "code")?).await
    }
    pub async fn finish_logout(
        &self,
        p: Pending,
        request: &str,
        receipt: &str,
    ) -> Result<LogoutReason> {
        let data = self.result(&p, request, receipt, true).await?;
        if data["action"] != "logout" {
            return Err(Error::InvalidProof);
        }
        match (data["ended"].as_bool(), data["reason"].as_str()) {
            (Some(true), Some("signed_out") | None) => Ok(LogoutReason::SignedOut),
            (Some(true), Some("already_ended")) => Ok(LogoutReason::AlreadyEnded),
            (Some(false), Some("session_changed")) => Ok(LogoutReason::SessionChanged),
            _ => Err(Error::InvalidResponse),
        }
    }
    async fn exchange(&self, p: Pending, code: &str) -> Result<Session> {
        if !opaque(code) {
            return Err(Error::InvalidProof);
        }
        let started = now();
        let tokens: Tokens = self
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", &p.callback),
                    ("code_verifier", &p.verifier),
                ],
                false,
            )
            .await?;
        tokens.validate()?;
        let id_token = tokens.id_token.ok_or(Error::InvalidResponse)?;
        let claims = self.verify_login(&id_token, &p.nonce).await?;
        let session = Session {
            issuer: p.issuer,
            client_id: p.app,
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            id_token,
            exp: started + tokens.expires_in,
            sub: claims.sub,
            sid: claims.sid,
            auth_time: claims.auth_time,
            scope: tokens.scope,
        };
        self.introspect(&session, Activity::Passive).await?;
        Ok(session)
    }
    /// For a caller holding an exclusive session lock. Prefer `Client::managed`
    /// when multiple requests may use the same refresh credential.
    pub async fn refresh(&self, old: Session) -> Result<Session> {
        self.bound(&old)?;
        let refresh = old.refresh_token.as_deref().ok_or(Error::Inactive)?;
        let started = now();
        let tokens: Tokens = self
            .form(
                "/oauth/token",
                &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
                false,
            )
            .await?;
        tokens.validate()?;
        if tokens
            .refresh_token
            .as_deref()
            .is_none_or(|v| same(v, refresh))
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Session {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            scope: tokens.scope,
            exp: started + tokens.expires_in,
            ..old
        })
    }
    pub async fn revoke(&self, session: &Session) -> Result<()> {
        self.bound(session)?;
        self.form::<Value>("/oauth/revoke", &[("token", &session.access_token)], false)
            .await?;
        Ok(())
    }
    pub async fn logout_confirmation(&self, session: &Session) -> Result<String> {
        let reply: Value = crate::http::send(
            self.bearer("/api/v1/app/logout", Method::POST, session)
                .await?
                .json(&serde_json::json!({})),
            false,
        )
        .await?;
        if reply["status"] != "confirm" {
            return Err(Error::InvalidResponse);
        }
        self.trusted_url(field(&reply, "url")?, "/logout/confirm")
    }
    pub(crate) fn trusted_url(&self, raw: &str, path: &str) -> Result<String> {
        let parsed = Url::parse(raw).map_err(|_| Error::InvalidResponse)?;
        if parsed.origin().ascii_serialization() != self.issuer()
            || parsed.path() != path
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(Error::InvalidResponse);
        }
        Ok(raw.into())
    }
}
pub(crate) fn field<'a>(data: &'a Value, key: &str) -> Result<&'a str> {
    data.get(key)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)
}

// In the standard, user-confirmed RP flow only the client ID and state go
// into the browser URL. Prefer `end_session_ticket` for sid-bound logout.
pub struct LogoutRedirect {
    pub url: String,
    pub pending: LogoutState,
}
#[derive(Serialize, Deserialize)]
pub struct LogoutState {
    state: String,
    expires: u64,
}
impl LogoutState {
    /// Lookup key within the initiating browser session, never an authorization credential.
    pub fn state(&self) -> &str {
        &self.state
    }
    /// Absolute Unix time in seconds. Consume the stored state once, before this deadline.
    pub fn expires_at(&self) -> u64 {
        self.expires
    }
    fn new(registered_callback: &str) -> Result<Self> {
        let callback = Url::parse(registered_callback).map_err(|_| Error::Configuration)?;
        if callback.scheme() != "https"
            || callback.host().is_none()
            || registered_callback.len() > 2048
            || callback.query_pairs().any(|(k, _)| k == "state")
            || callback.fragment().is_some()
            || !callback.username().is_empty()
            || callback.password().is_some()
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            state: random(),
            expires: now() + 300,
        })
    }
    /// Call after taking the pending state once from the initiating browser record.
    pub fn verify_query(self, raw: &str) -> Result<()> {
        let values = parse_query(raw)?;
        if values.contains_key("error") {
            return Err(Error::InvalidProof);
        }
        self.verify(values.get("state").ok_or(Error::InvalidProof)?)
    }
    pub fn verify(self, state: &str) -> Result<()> {
        if self.expires <= now() || !same(&self.state, state) {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}
impl Client {
    /// Build an ID-confirmed return URL using a callback from trusted application configuration.
    pub fn end_session(&self, registered_callback: &str) -> Result<LogoutRedirect> {
        let pending = LogoutState::new(registered_callback)?;
        let mut url =
            Url::parse(&format!("{}/logout", self.issuer())).map_err(|_| Error::Configuration)?;
        url.query_pairs_mut()
            .append_pair("client_id", self.client_id())
            .append_pair("post_logout_redirect_uri", registered_callback)
            .append_pair("state", &pending.state);
        Ok(LogoutRedirect {
            url: url.into(),
            pending,
        })
    }
}
