//! Optional Axum adapter. Resolve the local HttpOnly cookie in application
//! middleware, then call `authorize` once for the protected request.
use super::*;
use ::axum::{
    extract::FromRequestParts,
    http::{StatusCode, request::Parts},
};

#[derive(Clone)]
pub struct Authenticated(pub Identity);

pub fn status(e: Error) -> StatusCode {
    match e {
        Error::Inactive | Error::InteractionRequired | Error::Uncertain => StatusCode::UNAUTHORIZED,
        Error::AccessDenied | Error::InvalidProof => StatusCode::FORBIDDEN,
        Error::InvalidInput => StatusCode::BAD_REQUEST,
        Error::SessionChanged | Error::Conflict => StatusCode::CONFLICT,
        Error::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
pub async fn authorize(
    client: &Client,
    store: &impl Store,
    key: &str,
    activity: Activity,
) -> std::result::Result<Authenticated, StatusCode> {
    let session = client.managed(store, key).await.map_err(status)?;
    let identity = client
        .introspect(&session, activity)
        .await
        .map_err(status)?;
    Ok(Authenticated(identity))
}
/// Insert the output of `authorize` in this request's extensions only.
impl<S: Send + Sync> FromRequestParts<S> for Authenticated {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}
