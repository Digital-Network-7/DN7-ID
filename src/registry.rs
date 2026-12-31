//! Public, read-only Cargo sparse index. Release archives and the index are
//! compiled together, without filesystem access, credentials or upload routes.
use crate::{State, crypto::hash};
use axum::{
    Router,
    body::Body,
    extract::{Path, State as S},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::sync::LazyLock;

const INDEX: &str = include_str!("../sdk/registry/index");
static INDEX_TAG: LazyLock<String> = LazyLock::new(|| format!("W/\"{}\"", hash(INDEX)));
const ARCHIVES: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/sdk_packages.rs"));
const CONTENT: &str = "application/octet-stream";

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/sdk/cargo/config.json", get(config))
        .route("/sdk/cargo/dn/7-/dn7-id-sdk", get(index))
        .route("/sdk/crates/dn7-id-sdk/{version}/download", get(download))
        .route(
            "/dn7-id.d.ts",
            get(async || include_str!("../sdk/browser/dn7-id.d.ts")),
        )
        .route(
            "/sdk/check-browser.mjs",
            get(async || {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../sdk/check-browser.mjs"),
                )
            }),
        )
}
fn cached(h: &HeaderMap, tag: &str, content: &'static str, body: Body) -> Response {
    let fresh = h
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| matches!(v.trim(), "*") || v.trim() == tag);
    if fresh {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, tag)]).into_response();
    }
    ([(header::ETAG, tag), (header::CONTENT_TYPE, content)], body).into_response()
}
async fn config(S(s): S<State>, h: HeaderMap) -> Response {
    let body=serde_json::json!({"dl":format!("{}/sdk/crates/{{crate}}/{{version}}/download",s.cfg.issuer)}).to_string();
    let tag = format!("W/\"{}\"", hash(&body));
    cached(&h, &tag, "application/json", Body::from(body))
}
async fn index(h: HeaderMap) -> Response {
    cached(
        &h,
        &INDEX_TAG,
        "text/plain; charset=utf-8",
        Body::from(INDEX),
    )
}
async fn download(Path(version): Path<String>) -> Response {
    match ARCHIVES.binary_search_by_key(&version.as_str(), |v| v.0) {
        Ok(i) => ([(header::CONTENT_TYPE, CONTENT)], Body::from(ARCHIVES[i].1)).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
