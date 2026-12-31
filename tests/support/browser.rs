use super::*;

const ORIGIN_APP: &str = "https://drive.dn7.cn";
const START: &str = "/api/v1/app/browser";
const FINISH: &str = "/api/v1/app/browser/result";

async fn start(f: &Instance, app: &Site, status: u16) -> Value {
    let pkce = URL_SAFE_NO_PAD.encode(Sha256::digest(app.verifier.as_bytes()));
    protocol(
        &f.router,
        START,
        &app.auth,
        &[
            ("action", "login"),
            ("redirect_uri", &app.callback),
            ("state", "browser-state"),
            ("nonce", "browser-nonce"),
            ("scope", "openid"),
            ("dn7_watch", "true"),
            ("response_type", "code"),
            ("code_challenge_method", "S256"),
            ("code_challenge", &pkce),
        ],
        status,
    )
    .await
}
async fn silent(b: &Browser, ticket: &Value, origin: &str, status: u16) -> Value {
    let req = Request::post("/api/v1/auth/silent")
        .header("origin", origin)
        .header("content-type", "application/json")
        .header("user-agent", b.device)
        .header(
            "cookie",
            b.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
        .body(Body::from(json!({"request":ticket["request"],"sdk":"dn7-id-browser","sdk_version":env!("CARGO_PKG_VERSION"),"protocol":1}).to_string()))
        .unwrap();
    let r = b.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status().as_u16(), status);
    if status == 200 {
        assert_eq!(r.headers()["access-control-allow-origin"], origin);
        assert_eq!(r.headers()["access-control-allow-credentials"], "true");
    } else {
        assert!(!r.headers().contains_key("access-control-allow-origin"));
    }
    let body: Value =
        serde_json::from_slice(&to_bytes(r.into_body(), 4096).await.unwrap()).unwrap();
    for field in [
        "user",
        "origin",
        "code",
        "redirect",
        "token",
        "access_token",
        "app",
        "current",
    ] {
        assert!(body.get(field).is_none());
    }
    body
}
async fn finish(f: &Instance, app: &Site, ticket: &Value, answer: &Value, status: u16) -> Value {
    protocol(
        &f.router,
        FINISH,
        &app.auth,
        &[
            ("request", ticket["request"].as_str().unwrap()),
            ("receipt", answer["receipt"].as_str().unwrap()),
        ],
        status,
    )
    .await
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn browser_internal_login_and_confirmed_logout() {
    let f = Instance::start().await;
    let mut user = f.system_admin().await;
    let site = Site::register(
        &mut user,
        json!({"app_type":"internal","service_key":"drive","name":"Drive","home":ORIGIN_APP,"icon":"https://cdn.dn7.cn/drive.png",
      "callbacks":[format!("{ORIGIN_APP}/return")],"enabled":true}),
    )
    .await;
    let other = Site::register(
        &mut user,
        json!({"app_type":"internal","service_key":"other","name":"Other","home":ORIGIN_APP,
      "callbacks":[format!("{ORIGIN_APP}/other")],"enabled":true}),
    )
    .await;
    let authorized = Site::register(&mut user, app_config("authorized")).await;
    start(&f, &authorized, 401).await;
    let ticket = start(&f, &site, 200).await;
    assert_eq!(ticket["origin"], ORIGIN_APP);
    let top = site.request(&user, "openid", "").await;
    let page = f
        .router
        .clone()
        .oneshot(
            Request::get(format!("/authorize?request={top}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    assert!(
        page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("img-src 'self' data: https://cdn.dn7.cn;")
    );
    let url = url::Url::parse(ticket["frame"].as_str().unwrap()).unwrap();
    let response = f
        .router
        .clone()
        .oneshot(
            Request::get(&url[url::Position::BeforePath..])
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains(&format!("frame-ancestors {ORIGIN_APP};"))
    );
    assert!(!response.headers().contains_key("x-frame-options"));
    for path in [
        "/api/v1/auth/silent",
        "/api/v1/auth/direct",
        "/api/v1/auth/direct/logout",
    ] {
        let preflight = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri(path)
                    .header("origin", ORIGIN_APP)
                    .header("access-control-request-method", "POST")
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), 204);
        assert_eq!(
            preflight.headers()["access-control-allow-origin"],
            ORIGIN_APP
        );
        assert_eq!(
            preflight.headers()["access-control-allow-credentials"],
            "true"
        );
    }
    silent(&user, &ticket, "https://other.dn7.cn", 403).await;
    let mut guest = f.browser();
    let absent = silent(&guest, &ticket, ORIGIN_APP, 200).await;
    assert_eq!(absent["status"], "login_required");
    assert!(absent["dn7_watch"].is_string());
    let form = guest
        .post("embed/login", json!({"request":ticket["request"]}), 200)
        .await;
    assert_eq!(form["status"], "login");
    assert_eq!(form["origin"], ORIGIN_APP);
    let reply = silent(&user, &ticket, ORIGIN_APP, 200).await;
    assert_eq!(reply["status"], "complete");
    silent(&user, &ticket, ORIGIN_APP, 400).await;
    finish(&f, &other, &ticket, &reply, 400).await;
    let second = start(&f, &site, 200).await;
    finish(&f, &site, &second, &reply, 400).await;
    let code = finish(&f, &site, &ticket, &reply, 200).await;
    assert_eq!(code["state"], "browser-state");
    assert_eq!(code["iss"], ORIGIN);
    finish(&f, &site, &ticket, &reply, 400).await;
    let tokens = site.exchange(&f, code["code"].as_str().unwrap(), 200).await;
    assert_eq!(site.inspect(&f, &tokens).await["active"], true);
    let embedded = user
        .post("embed/login", json!({"request":second["request"]}), 200)
        .await;
    assert_eq!(embedded["origin"], ORIGIN_APP);
    assert!(embedded.get("code").is_none());
    assert!(finish(&f, &site, &second, &embedded, 200).await["code"].is_string());
    let out = protocol(
        &f.router,
        START,
        &site.auth,
        &[
            ("action", "logout"),
            ("redirect_uri", &site.callback),
            ("token", tokens["access_token"].as_str().unwrap()),
        ],
        200,
    )
    .await;
    let prompt = user
        .post("embed/logout", json!({"request":out["request"]}), 200)
        .await;
    assert_eq!(prompt["status"], "confirm");
    assert_eq!(site.inspect(&f, &tokens).await["active"], true);
    let done = user
        .post(
            "embed/logout",
            json!({"request":out["request"],"confirmed":true,"current":prompt["current"]}),
            200,
        )
        .await;
    assert_eq!(done["status"], "done");
    assert_eq!(finish(&f, &site, &out, &done, 200).await["ended"], true);
    assert_eq!(site.inspect(&f, &tokens).await["active"], false);
    f.close().await;
}
#[path = "direct.rs"]
mod direct;
