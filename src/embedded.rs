//! Release binaries serve the SPA from read-only bytes, independent of the working directory.
use axum::{
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};

pub(crate) fn serve(req: Request) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    let path = req.uri().path();
    let (mime, data): (&str, &'static [u8]) = match path {
        "/dn7-id.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../web/dist/dn7-id.js"),
        ),
        "/dn7-id.d.ts" => (
            "text/plain; charset=utf-8",
            include_bytes!("../web/dist/dn7-id.d.ts"),
        ),
        "/mark.svg" => ("image/svg+xml", include_bytes!("../web/dist/mark.svg")),
        "/manifest.webmanifest" => (
            "application/manifest+json",
            include_bytes!("../web/dist/manifest.webmanifest"),
        ),
        "/apple-touch-icon.png" => (
            "image/png",
            include_bytes!("../web/dist/apple-touch-icon.png"),
        ),
        "/icon-192.png" => ("image/png", include_bytes!("../web/dist/icon-192.png")),
        "/icon-512.png" => ("image/png", include_bytes!("../web/dist/icon-512.png")),
        p if p.starts_with("/assets/") => include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs")),
        _ => (
            "text/html; charset=utf-8",
            include_bytes!("../web/dist/index.html"),
        ),
    };
    let body = if req.method() == Method::HEAD {
        Body::empty()
    } else {
        Body::from(data)
    };
    Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, data.len())
        .body(body)
        .expect("valid embedded resource headers")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};

    fn get(path: &str) -> Response {
        serve(Request::get(path).body(Body::empty()).unwrap())
    }

    #[tokio::test]
    async fn ui_routes_and_bundle_are_available_without_files() {
        for path in [
            "/",
            "/account/security",
            "/account/security/passkeys",
            "/admin/users",
            "/docs?type=authorized",
        ] {
            let res = get(path);
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");
            let html = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
            let html = std::str::from_utf8(&html).unwrap();
            let mut referenced = 0;
            for src in html.split('"').filter(|s| s.starts_with("/assets/")) {
                let resource = get(src);
                assert_eq!(resource.status(), StatusCode::OK, "{src}");
                let content = resource.headers()["content-type"].to_str().unwrap();
                assert!(content.contains(if src.ends_with(".js") {
                    "javascript"
                } else {
                    "css"
                }));
                referenced += 1;
            }
            assert!(referenced >= 2);
        }
        assert!(
            get("/dn7-id.js").headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/javascript")
        );
        assert_eq!(get("/mark.svg").headers()["content-type"], "image/svg+xml");
    }

    #[test]
    fn install_metadata_and_icons_are_not_spa_routes() {
        assert_eq!(
            get("/manifest.webmanifest").headers()["content-type"],
            "application/manifest+json"
        );
        for icon in ["/apple-touch-icon.png", "/icon-192.png", "/icon-512.png"] {
            assert_eq!(get(icon).headers()["content-type"], "image/png", "{icon}");
        }
    }

    #[tokio::test]
    async fn missing_assets_do_not_fall_back_to_html_and_head_has_no_body() {
        assert_eq!(get("/assets/missing.js").status(), StatusCode::NOT_FOUND);
        let head = serve(Request::head("/mark.svg").body(Body::empty()).unwrap());
        assert_eq!(
            head.headers()["content-length"],
            get("/mark.svg").headers()["content-length"]
        );
        assert!(to_bytes(head.into_body(), 0).await.unwrap().is_empty());
        let post = serve(Request::post("/").body(Body::empty()).unwrap());
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
