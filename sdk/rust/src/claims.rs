use super::*;
use crate::{
    auth::{field, random},
    http::send,
};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::sync::OnceCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Passive,
    UserAction,
}
/// Compare exact URIs. None omits a check. Some("") requires an unset endpoint.
#[derive(Debug, Clone, Copy, Default)]
pub struct Preflight<'a> {
    pub debug: bool,
    pub post_logout_redirect_uri: Option<&'a str>,
    pub webhook: Option<&'a str>,
    pub backchannel_logout_uri: Option<&'a str>,
}
impl Preflight<'_> {
    pub fn production() -> Self {
        Self::default()
    }
    pub fn debug() -> Self {
        Self {
            debug: true,
            ..Self::default()
        }
    }
}
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct PreflightReport {
    pub environment_matches: bool,
    pub redirect_uri_matches: bool,
    pub post_logout_redirect_uri_matches: Option<bool>,
    pub webhook_matches: Option<bool>,
    pub backchannel_logout_uri_matches: Option<bool>,
}
impl PreflightReport {
    /// True only when every requested setting matches. Not a user login or authorization.
    pub fn is_match(&self) -> bool {
        self.environment_matches
            && self.redirect_uri_matches
            && ![
                self.post_logout_redirect_uri_matches,
                self.webhook_matches,
                self.backchannel_logout_uri_matches,
            ]
            .contains(&Some(false))
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Group {
    pub id: Uuid,
    pub name: String,
}
#[derive(Clone)]
pub struct Identity {
    pub id: i64,
    pub sid: Uuid,
    pub expires_at: u64,
    pub groups: Vec<Group>,
    pub is_system_admin: bool,
    pub scopes: Vec<String>,
}
impl Identity {
    pub fn in_group(&self, id: Uuid) -> bool {
        self.groups.iter().any(|g| g.id == id)
    }
    pub fn has(&self, scope: Scope) -> bool {
        self.scopes.iter().any(|s| s == scope.name())
    }
}
#[derive(Deserialize)]
struct Active {
    sub: String,
    sid: Uuid,
    client_id: String,
    iss: String,
    exp: u64,
    scope: String,
    token_type: String,
    groups: Vec<Group>,
    is_system_admin: bool,
}
#[derive(Deserialize)]
pub struct Profile {
    pub sub: String,
    pub id: i64,
    pub preferred_username: String,
    pub nickname: String,
    pub picture: Option<String>,
    pub email_verified: bool,
    pub mfa_enabled: bool,
    pub email: Option<String>,
    pub registered_at: Option<String>,
    pub groups: Vec<Group>,
    pub is_system_admin: bool,
}
#[derive(Deserialize)]
pub struct Contact {
    pub id: i64,
    pub nickname: String,
    pub picture: Option<String>,
}

#[derive(Clone, Copy)]
pub enum Section {
    Overview,
    Profile,
    Security,
    Devices,
    Grants,
    History,
    Delete,
}
impl Section {
    fn name(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Profile => "profile",
            Self::Security => "security",
            Self::Devices => "devices",
            Self::Grants => "grants",
            Self::History => "history",
            Self::Delete => "delete",
        }
    }
}
pub struct AccountLink {
    pub url: String,
    pub pending: PendingReturn,
}
#[derive(Serialize, Deserialize)]
pub struct PendingReturn {
    state: String,
    expires: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Cancelled,
}
impl PendingReturn {
    /// Lookup key within the initiating browser session, never an authorization credential.
    pub fn state(&self) -> &str {
        &self.state
    }
    /// Absolute Unix time in seconds. Consume the stored state once, before this deadline.
    pub fn expires_at(&self) -> u64 {
        self.expires
    }
    /// Consume a browser-bound state exactly once. This is a navigation
    /// result, never a fresh grant or proof of a profile change.
    pub fn finish(self, state: &str, result: &str) -> Result<Outcome> {
        if self.expires <= now() || !same(&self.state, state) {
            return Err(Error::InvalidProof);
        }
        match result {
            "done" => Ok(Outcome::Done),
            "cancelled" => Ok(Outcome::Cancelled),
            _ => Err(Error::InvalidResponse),
        }
    }
}

/// Construct a fresh value per HTTP request. Both successful and failed
/// decisions are reused within this request only.
pub struct Request<'a> {
    client: &'a Client,
    session: &'a Session,
    activity: Activity,
    decision: OnceCell<Result<Identity>>,
}
impl Client {
    pub fn request<'a>(&'a self, session: &'a Session, activity: Activity) -> Request<'a> {
        Request {
            client: self,
            session,
            activity,
            decision: OnceCell::new(),
        }
    }
    pub async fn introspect(&self, s: &Session, activity: Activity) -> Result<Identity> {
        self.bound(s)?;
        let value: Value = self
            .form(
                "/oauth/introspect",
                &[
                    ("token", &s.access_token),
                    (
                        "activity",
                        if activity == Activity::UserAction {
                            "true"
                        } else {
                            "false"
                        },
                    ),
                ],
                activity == Activity::Passive,
            )
            .await?;
        match value["active"].as_bool() {
            Some(false) => return Err(Error::Inactive),
            None => return Err(Error::InvalidResponse),
            _ => (),
        }
        let a: Active = serde_json::from_value(value).map_err(|_| Error::InvalidResponse)?;
        if a.client_id != self.client_id()
            || a.iss != self.issuer()
            || a.token_type != "Bearer"
            || s.sub != a.sub
            || s.sid != a.sid
            || a.exp <= now()
        {
            return Err(Error::InvalidProof);
        }
        Ok(Identity {
            id: subject(&a.sub)?,
            sid: a.sid,
            expires_at: a.exp,
            groups: a.groups,
            is_system_admin: a.is_system_admin,
            scopes: a
                .scope
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect(),
        })
    }
    /// Verify this client's credentials and registration without opening a login transaction.
    /// The login callback is taken from this client. Never pass end-user input as configuration.
    pub async fn preflight(&self, expected: Preflight<'_>) -> Result<PreflightReport> {
        let mut pairs = vec![
            (
                "environment",
                if expected.debug {
                    "debug"
                } else {
                    "production"
                },
            ),
            ("redirect_uri", self.0.callback.as_str()),
        ];
        for (field, uri) in [
            (
                "post_logout_redirect_uri",
                expected.post_logout_redirect_uri,
            ),
            ("webhook", expected.webhook),
            ("backchannel_logout_uri", expected.backchannel_logout_uri),
        ] {
            if let Some(value) = uri {
                if value.len() > 2048 {
                    return Err(Error::InvalidInput);
                }
                pairs.push((field, value));
            }
        }
        let report: PreflightReport = self.form("/api/v1/app/preflight", &pairs, true).await?;
        if report.post_logout_redirect_uri_matches.is_some()
            != expected.post_logout_redirect_uri.is_some()
            || report.webhook_matches.is_some() != expected.webhook.is_some()
            || report.backchannel_logout_uri_matches.is_some()
                != expected.backchannel_logout_uri.is_some()
        {
            return Err(Error::InvalidResponse);
        }
        Ok(report)
    }
    pub async fn groups(&self) -> Result<Vec<Group>> {
        Ok(
            send::<Items<Group>>(self.basic(Method::GET, "/api/v1/app/groups").await?, true)
                .await?
                .items,
        )
    }
    /// Offline admission for independent API keys. Never use as browser authentication.
    pub async fn access(&self, user_id: i64) -> Result<bool> {
        if user_id <= 0 {
            return Err(Error::InvalidInput);
        }
        let data: Value = send(
            self.basic(Method::GET, &format!("/api/v1/app/users/{user_id}/access"))
                .await?,
            true,
        )
        .await?;
        data["allowed"].as_bool().ok_or(Error::InvalidResponse)
    }
    pub async fn watch(&self, ticket: &str) -> Result<bool> {
        if !(43..=180).contains(&ticket.len()) {
            return Err(Error::InvalidInput);
        }
        let data: Value = self
            .form("/oauth/watch", &[("watch", ticket)], true)
            .await?;
        data["changed"].as_bool().ok_or(Error::InvalidResponse)
    }
}
impl Request<'_> {
    pub async fn identity(&self) -> Result<&Identity> {
        self.decision
            .get_or_init(|| self.client.introspect(self.session, self.activity))
            .await
            .as_ref()
            .map_err(|e| *e)
    }
    async fn require(&self, scope: Scope) -> Result<()> {
        if self.identity().await?.has(scope) {
            Ok(())
        } else {
            Err(Error::AccessDenied)
        }
    }
    pub async fn profile(&self) -> Result<Profile> {
        let identity = self.identity().await?;
        let profile: Profile = send(
            self.client
                .bearer("/oauth/userinfo", Method::GET, self.session)
                .await?,
            true,
        )
        .await?;
        if identity.id != profile.id || self.session.sub != profile.sub {
            return Err(Error::InvalidProof);
        }
        Ok(profile)
    }
    pub async fn nickname(&self, nickname: &str, confirmed: bool) -> Result<()> {
        if !confirmed
            || nickname.trim().is_empty()
            || nickname.chars().count() > 40
            || nickname.chars().any(char::is_control)
        {
            return Err(Error::InvalidInput);
        }
        self.require(Scope::ProfileWrite).await?;
        send::<Value>(
            self.client
                .bearer("/api/v1/app/profile", Method::POST, self.session)
                .await?
                .json(&json!({"nickname":nickname,"confirmed":true})),
            false,
        )
        .await?;
        Ok(())
    }
    /// An empty body restores the default avatar.
    pub async fn avatar(&self, bytes: Vec<u8>, confirmed: bool) -> Result<Option<String>> {
        if !confirmed || bytes.len() > 2 * 1024 * 1024 {
            return Err(Error::InvalidInput);
        }
        self.require(Scope::ProfileWrite).await?;
        let data: Value = send(
            self.client
                .bearer("/api/v1/app/avatar", Method::POST, self.session)
                .await?
                .header("X-DN7-Confirmed", "1")
                .body(bytes),
            false,
        )
        .await?;
        serde_json::from_value(data.get("avatar").cloned().ok_or(Error::InvalidResponse)?)
            .map_err(|_| Error::InvalidResponse)
    }
    pub async fn contact(&self, id: i64) -> Result<Contact> {
        if id < 1 {
            return Err(Error::InvalidInput);
        }
        self.require(Scope::ContactsRead).await?;
        let contact: Contact = send(
            self.client
                .bearer(
                    &format!("/api/v1/app/users/{id}"),
                    Method::GET,
                    self.session,
                )
                .await?,
            true,
        )
        .await?;
        if contact.id != id {
            return Err(Error::InvalidProof);
        }
        Ok(contact)
    }
    pub async fn account_link(&self, section: Section, return_uri: &str) -> Result<AccountLink> {
        self.identity().await?;
        let state = random();
        let data: Value = send(
            self.client
                .bearer("/api/v1/app/account-link", Method::POST, self.session)
                .await?
                .json(&json!({"section":section.name(),"return_uri":return_uri,"state":state})),
            false,
        )
        .await?;
        let url = self.client.trusted_url(
            field(&data, "url")?,
            &format!("/account/{}", section.name()),
        )?;
        Ok(AccountLink {
            url,
            pending: PendingReturn {
                state,
                expires: now() + 1800,
            },
        })
    }
}
