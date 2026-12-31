//! Only these versioned public assets are compiled into the binary.
use super::*;
use axum::extract::Path;
pub(super) async fn asset(Path(name): Path<String>) -> Response {
    let body = match name.as_str() {
        "openapi.json" => include_str!("../docs/protocol/openapi.json"),
        "examples.json" => include_str!("../docs/protocol/examples.json"),
        "application-identity.md" => include_str!("../docs/protocol/application-identity.md"),
        "user-delegation.md" => include_str!("../docs/protocol/user-delegation.md"),
        "application-events.md" => include_str!("../docs/protocol/application-events.md"),
        "service-discovery.md" => include_str!("../docs/protocol/service-discovery.md"),
        "migration-0.1.14.md" => include_str!("../docs/protocol/migration-0.1.14.md"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let mime = if name.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    ([("content-type", mime)], body).into_response()
}
