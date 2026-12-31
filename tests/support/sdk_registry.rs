use super::*;
use sha2::Digest;

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn sparse_registry_is_public_immutable_and_read_only() {
    let f = Instance::start().await;
    let route = |path: &str, method: &str, etag: Option<&str>| {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(tag) = etag {
            req = req.header("If-None-Match", tag)
        }
        f.router.clone().oneshot(req.body(Body::empty()).unwrap())
    };
    let root = "/sdk/cargo/config.json";
    let index = "/sdk/cargo/dn/7-/dn7-id-sdk";
    let config = route(root, "GET", None).await.unwrap();
    assert_eq!(config.status(), 200);
    let cfg: Value =
        serde_json::from_slice(&to_bytes(config.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(
        cfg["dl"],
        format!("{ORIGIN}/sdk/crates/{{crate}}/{{version}}/download")
    );
    assert!(cfg.get("api").is_none());
    let listing = route(index, "GET", None).await.unwrap();
    assert_eq!(listing.status(), 200);
    let tag = listing.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(route(index, "GET", Some(&tag)).await.unwrap().status(), 304);
    assert_eq!(route(index, "POST", None).await.unwrap().status(), 405);
    assert_eq!(
        route("/sdk/cargo/un/kn/unknown", "GET", None)
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        route("/sdk/crates/dn7-id-sdk/unknown/download", "GET", None)
            .await
            .unwrap()
            .status(),
        404
    );
    let bytes = to_bytes(listing.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let mut current = false;
    for line in std::str::from_utf8(&bytes).unwrap().lines() {
        let pack: Value = serde_json::from_str(line).unwrap();
        let v = pack["vers"].as_str().unwrap();
        current |= v == env!("CARGO_PKG_VERSION");
        let path = format!("/sdk/crates/dn7-id-sdk/{v}/download");
        let item = route(&path, "GET", None).await.unwrap();
        assert_eq!(item.status(), 200);
        assert!(
            item.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        let blob = to_bytes(item.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(hex::encode(sha2::Sha256::digest(&blob)), pack["cksum"]);
        assert_eq!(route(&path, "HEAD", None).await.unwrap().status(), 200);
    }
    assert!(current);
    f.close().await;
}
