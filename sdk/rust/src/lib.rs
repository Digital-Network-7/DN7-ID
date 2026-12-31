#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod auth;
#[cfg(feature = "axum")]
pub mod axum;
mod claims;
mod discovery;
mod events;
mod http;
mod session;
mod verify;
pub use auth::*;
pub use claims::*;
pub use events::*;
pub use http::Client;
pub use session::*;
pub use uuid::Uuid;
pub use verify::LogoutNotice;

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ISSUER: &str = "https://id.dn7.cn";
pub type Result<T> = std::result::Result<T, Error>;

/// Errors deliberately omit request bodies, callback parameters and credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Configuration,
    InvalidInput,
    InvalidProof,
    InvalidResponse,
    InvalidClient,
    Inactive,
    AccessDenied,
    InteractionRequired,
    SessionChanged,
    Conflict,
    Storage,
    RateLimited,
    Unavailable,
    Uncertain,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DN7 ID: {self:?}")
    }
}
impl std::error::Error for Error {}
impl Error {
    /// A new login is needed after rejection or when an ambiguous refresh
    /// can no longer fall back to a still-live access token.
    pub fn requires_login(self) -> bool {
        matches!(self, Self::Inactive | Self::Uncertain)
    }
    pub fn temporary(self) -> bool {
        matches!(
            self,
            Self::Unavailable | Self::RateLimited | Self::Storage | Self::Conflict
        )
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn opaque(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn subject(s: &str) -> Result<i64> {
    let uid = s.parse::<i64>().map_err(|_| Error::InvalidResponse)?;
    if uid < 1 || uid.to_string() != s {
        return Err(Error::InvalidResponse);
    }
    Ok(uid)
}
fn same(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
#[derive(Deserialize)]
struct Items<T> {
    items: Vec<T>,
}
