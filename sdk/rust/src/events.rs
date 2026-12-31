use super::*;
use crate::http::send;
use hmac::{Hmac, Mac};
use reqwest::Method;
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind {
    #[serde(rename = "profile.updated")]
    ProfileUpdated,
    #[serde(rename = "groups.changed")]
    GroupsChanged,
    #[serde(rename = "access.changed")]
    AccessChanged,
    #[serde(rename = "grant.changed")]
    GrantChanged,
    #[serde(rename = "session.revoked")]
    SessionRevoked,
    #[serde(rename = "account.removed")]
    AccountRemoved,
    #[serde(other)]
    Other,
}
#[derive(Deserialize)]
pub struct Event {
    pub id: Uuid,
    pub user_id: i64,
    pub at: String,
    #[serde(rename = "type")]
    pub kind: EventKind,
    pub data: serde_json::Value,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    Deleted,
    Anonymized,
    NoData,
    RetainedByLaw,
    Failed,
}
impl Cleanup {
    fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Anonymized => "anonymized",
            Self::NoData => "no_data",
            Self::RetainedByLaw => "retained_by_law",
            Self::Failed => "failed",
        }
    }
}
pub struct Webhook(Zeroizing<String>);
impl Webhook {
    pub fn new(signing_key: &str) -> Result<Self> {
        if !(32..=128).contains(&signing_key.len()) {
            return Err(Error::Configuration);
        }
        Ok(Self(Zeroizing::new(signing_key.into())))
    }
    /// Pass the original request bytes, before JSON parsing or transformation.
    pub fn verify(&self, timestamp: &str, signature: &str, body: &[u8]) -> Result<Event> {
        if body.len() > 256 * 1024
            || signature.len() != 64
            || timestamp.len() > 20
            || !timestamp.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidProof);
        }
        let sent = timestamp.parse::<u64>().map_err(|_| Error::InvalidProof)?;
        if now().abs_diff(sent) > 300 {
            return Err(Error::InvalidProof);
        }
        let mut mac =
            Hmac::<Sha256>::new_from_slice(self.0.as_bytes()).map_err(|_| Error::InvalidProof)?;
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        mac.verify_slice(&hex::decode(signature).map_err(|_| Error::InvalidProof)?)
            .map_err(|_| Error::InvalidProof)?;
        let event: Event = serde_json::from_slice(body).map_err(|_| Error::InvalidResponse)?;
        if event.user_id <= 0 || event.id.is_nil() {
            return Err(Error::InvalidResponse);
        }
        Ok(event)
    }
}
/// Implement each operation as a durable transaction. Repeated deliveries
/// return the previously committed result. Never deduplicate by user ID.
pub trait Inbox: Sync {
    fn apply(&self, event: &Event) -> impl Future<Output = Result<Option<Cleanup>>> + Send;
    fn revoke(&self, notice: &LogoutNotice) -> impl Future<Output = Result<()>> + Send;
}
impl Client {
    pub async fn events(&self) -> Result<Vec<Event>> {
        Ok(
            send::<Items<Event>>(self.basic(Method::GET, "/oauth/events").await?, true)
                .await?
                .items,
        )
    }
    pub async fn acknowledge(&self, event: &Event, result: Option<Cleanup>) -> Result<()> {
        if event.kind == EventKind::Other
            || (event.kind == EventKind::AccountRemoved) != result.is_some()
        {
            return Err(Error::InvalidInput);
        }
        let id = event.id.to_string();
        let mut pairs = vec![("event_id", id.as_str())];
        if let Some(cleanup) = result {
            pairs.push(("result", cleanup.as_str()))
        }
        self.form::<serde_json::Value>("/oauth/events", &pairs, false)
            .await?;
        Ok(())
    }
    /// Also use this for verified webhooks. Return 2xx only after committing.
    pub async fn process_event(&self, inbox: &impl Inbox, event: &Event) -> Result<()> {
        if event.kind == EventKind::Other {
            return Err(Error::InvalidInput);
        }
        let result = inbox.apply(event).await?;
        self.acknowledge(event, result).await
    }
    pub async fn backchannel(&self, inbox: &impl Inbox, logout_token: &str) -> Result<()> {
        inbox.revoke(&self.verify_logout(logout_token).await?).await
    }
}
