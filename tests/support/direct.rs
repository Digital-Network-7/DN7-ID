use super::*;

async fn app(admin: &mut Browser) -> Site {
    Site::register(admin,json!({"app_type":"internal","service_key":"drive","name":"Drive",
       "home":ORIGIN_APP,"callbacks":[format!("{ORIGIN_APP}/return"),"https://drive.dn7.cn:8443/done","https://other.example.org/done"],"enabled":true})).await
}

async fn charged(f: &Instance) -> i64 {
    use redis::AsyncCommands;
    let mut db = redis::Client::open(f.state.cfg.redis.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let key = format!(
        "{}:authz-total:{}",
        f.database,
        URL_SAFE_NO_PAD.encode(Sha256::digest("all"))
    );
    db.get::<_, Option<i64>>(key)
        .await
        .unwrap()
        .unwrap_or_default()
}

async fn begin(f: &Instance, site: &Site, status: u16) -> Value {
    let pkce = URL_SAFE_NO_PAD.encode(Sha256::digest(site.verifier.as_bytes()));
    protocol(
        &f.router,
        START,
        &site.auth,
        &[
            ("action", "login"),
            ("ui", "custom"),
            ("redirect_uri", &site.callback),
            ("state", "custom-state"),
            ("nonce", "custom-nonce"),
            ("scope", "openid"),
            ("response_type", "code"),
            ("code_challenge_method", "S256"),
            ("code_challenge", &pkce),
        ],
        status,
    )
    .await
}

async fn step(
    b: &mut Browser,
    req: &Value,
    origin: &str,
    op: &str,
    mut data: Value,
    expected: u16,
) -> Value {
    data["request"] = req["request"].clone();
    data["step"] = json!(op);
    data["sdk"] = json!("dn7-id-browser");
    data["sdk_version"] = json!(env!("CARGO_PKG_VERSION"));
    data["protocol"] = json!(1);
    let request = Request::post("/api/v1/auth/direct")
        .header("origin", origin)
        .header("user-agent", b.device)
        .header(
            "cookie",
            b.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
        .header("content-type", "application/json")
        .body(Body::from(data.to_string()))
        .unwrap();
    let result = b.router.clone().oneshot(request).await.unwrap();
    let status = result.status();
    if origin != ORIGIN_APP || req["ui"] != "custom" {
        assert!(!result.headers().contains_key("access-control-allow-origin"));
    } else if status.is_success() {
        assert_eq!(result.headers()["access-control-allow-origin"], ORIGIN_APP);
        assert_eq!(result.headers()["access-control-allow-credentials"], "true");
    }
    assert_eq!(result.headers()["cache-control"], "no-store");
    for set in result.headers().get_all("set-cookie") {
        let value = set.to_str().unwrap();
        assert!(value.contains("HttpOnly; SameSite=Lax") && !value.contains("Domain="));
        let (key, value) = value.split(';').next().unwrap().split_once('=').unwrap();
        b.cookies.insert(key.to_string(), value.to_string());
    }
    let result: Value =
        serde_json::from_slice(&to_bytes(result.into_body(), 128 * 1024).await.unwrap()).unwrap();
    assert_eq!(status.as_u16(), expected, "{op}: {:?}", result.get("error"));
    for key in [
        "code",
        "user",
        "codes",
        "current",
        "sid",
        "access_token",
        "id_token",
        "secret",
        "email",
        "groups",
        "redirect",
    ] {
        assert!(result.get(key).is_none(), "{key}");
    }
    result
}

async fn proof(b: &mut Browser, t: &Value, action: &str) -> Value {
    let mut r = step(
        b,
        t,
        ORIGIN_APP,
        "verify",
        json!({"action":action,"conditional":true}),
        200,
    )
    .await;
    if r["stage"] == "click" {
        r = step(
            b,
            t,
            ORIGIN_APP,
            "solve",
            json!({"action":action,"ticket":r["ticket"]}),
            200,
        )
        .await;
    }
    assert_eq!(r["stage"], "passed");
    if action == "login" {
        assert!(r["passkey"]["publicKey"].is_object())
    }
    r["ticket"].clone()
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn direct_registration_password_sso_and_bound_receipt() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let site = app(&mut admin).await;
    let mut b = f.browser();
    let t = begin(&f, &site, 200).await;
    assert_eq!(t["ui"], "custom");
    assert_eq!(t["origin"], ORIGIN_APP);
    assert!(t.get("frame").is_none());
    let first = step(&mut b, &t, ORIGIN_APP, "begin", json!({}), 200).await;
    assert_eq!(first["status"], "login");
    assert!(first["hint"].is_null());
    let mut fields = registration("DeskLocal");
    let missing = step(&mut b, &t, ORIGIN_APP, "register", fields.clone(), 400).await;
    assert_eq!(missing["error"], "human_required");
    fields["human_ticket"] = proof(&mut b, &t, "register").await;
    let done = step(&mut b, &t, ORIGIN_APP, "register", fields, 200).await;
    assert_eq!(done["status"], "signed_in");
    assert_eq!(b.get("session", 200).await["user"]["username"], "DeskLocal");
    let previous = charged(&f).await;
    step(&mut b, &t, ORIGIN_APP, "unexpected", json!({}), 400).await;
    step(
        &mut b,
        &t,
        ORIGIN_APP,
        "verify",
        json!({"action":"unused"}),
        400,
    )
    .await;
    step(
        &mut b,
        &t,
        ORIGIN_APP,
        "continue",
        json!({"resume":"expired-resume-ticket"}),
        400,
    )
    .await;
    let mut other = f.browser();
    step(
        &mut other,
        &t,
        ORIGIN_APP,
        "continue",
        json!({"resume":done["resume"]}),
        401,
    )
    .await;
    assert_eq!(charged(&f).await, previous);
    let receipt = step(
        &mut b,
        &t,
        ORIGIN_APP,
        "continue",
        json!({"resume":done["resume"]}),
        200,
    )
    .await;
    assert_eq!(receipt["status"], "complete");
    assert_eq!(charged(&f).await, previous + 1);
    let result = finish(&f, &site, &t, &receipt, 200).await;
    assert_eq!(result["state"], "custom-state");
    let tokens = site
        .exchange(&f, result["code"].as_str().unwrap(), 200)
        .await;
    assert_eq!(site.inspect(&f, &tokens).await["active"], true);
    finish(&f, &site, &t, &receipt, 400).await;
    step(&mut b, &t, ORIGIN_APP, "begin", json!({}), 400).await;
    let second = begin(&f, &site, 200).await;
    assert_eq!(
        step(&mut b, &second, ORIGIN_APP, "begin", json!({}), 200).await["status"],
        "complete"
    );
    b.post("auth/logout", json!({}), 200).await;
    let t = begin(&f, &site, 200).await;
    assert_eq!(
        step(&mut b, &t, ORIGIN_APP, "begin", json!({}), 200).await["hint"],
        "DeskLocal"
    );
    let human = proof(&mut b, &t, "login").await;
    let login = step(
        &mut b,
        &t,
        ORIGIN_APP,
        "login",
        json!({"login":"DeskLocal","password":PASSWORD,"human_ticket":human}),
        200,
    )
    .await;
    assert_eq!(login["status"], "signed_in");
    let target: Option<String> = sqlx::query_scalar(
        "SELECT target FROM audit WHERE action='login' ORDER BY at DESC LIMIT 1",
    )
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(target.as_deref(), Some(site.id.as_str()));
    let records = b.get("account/history?q=drive.dn7.cn", 200).await;
    assert_eq!(records["items"][0]["detail"]["origin"], ORIGIN_APP);
    b.post("auth/logout", json!({}), 200).await;
    assert!(b.get("session", 200).await["hint"].is_null());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn direct_registration_origin_purpose_proofs_and_liveness() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let site = app(&mut admin).await;
    let external = Site::register(&mut admin, app_config("authorized")).await;
    begin(&f, &external, 401).await;
    let mut b = f.browser();
    let t = begin(&f, &site, 200).await;
    for origin in [
        "https://drive.dn7.cn:8443",
        "https://id.dn7.cn",
        "https://other.example.org",
        "null",
    ] {
        step(&mut b, &t, origin, "begin", json!({}), 403).await;
    }
    let old = start(&f, &site, 200).await;
    step(&mut b, &old, ORIGIN_APP, "begin", json!({}), 400).await;
    silent(&b, &t, ORIGIN_APP, 400).await;
    step(
        &mut b,
        &t,
        ORIGIN_APP,
        "verify",
        json!({"action":"forgot"}),
        400,
    )
    .await;
    step(
        &mut b,
        &t,
        ORIGIN_APP,
        "second",
        json!({"recovery_code":"not-supported"}),
        400,
    )
    .await;
    let human = proof(&mut b, &t, "login").await;
    let other = begin(&f, &site, 200).await;
    let denied = step(
        &mut b,
        &other,
        ORIGIN_APP,
        "login",
        json!({"login":"AdminDemo","human_ticket":human,"password":PASSWORD}),
        400,
    )
    .await;
    assert_eq!(denied["error"], "human_required");
    let r = step(&mut b, &t, ORIGIN_APP, "begin", json!({}), 200).await;
    assert_eq!(r["status"], "login");
    let hosts = admin
        .call("GET", "/.well-known/webauthn", Value::Null, 200)
        .await;
    assert_eq!(
        hosts["origins"],
        json!([ORIGIN_APP, "https://drive.dn7.cn:8443"])
    );
    sqlx::query("UPDATE clients SET enabled=false WHERE id=$1")
        .bind(&site.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    step(&mut b, &t, ORIGIN_APP, "begin", json!({}), 400).await;
    assert_eq!(
        admin
            .call("GET", "/.well-known/webauthn", Value::Null, 200)
            .await["origins"],
        json!([])
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn direct_local_debug_requires_id_confirmation_and_live_parent() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let site = app(&mut admin).await;
    let callback = "https://localhost:8443/auth/return";
    let keys = admin
        .post(
            "admin/apps/debug",
            json!({"id":site.id,"action":"enable","callbacks":[callback]}),
            200,
        )
        .await;
    let local = Site::from_credentials("/oauth", callback.into(), &keys);
    let t = begin(&f, &local, 200).await;
    assert_eq!(t["debug"], true);
    assert_eq!(t["origin"], "https://localhost:8443");
    start(&f, &local, 401).await;
    signout(&f, &local, &Value::Null, 401).await;
    step(
        &mut admin,
        &t,
        "https://localhost:8443",
        "begin",
        json!({}),
        403,
    )
    .await;
    let review = admin
        .post(
            "auth/direct/local",
            json!({"step":"review","request":t["request"]}),
            200,
        )
        .await;
    assert_eq!(review["callback"], callback);
    assert_eq!(review["origin"], t["origin"]);
    let previous = charged(&f).await;
    admin
        .post(
            "auth/direct/local",
            json!({"step":"approve","request":t["request"],"ticket":"expired-review-ticket"}),
            400,
        )
        .await;
    admin.post("auth/direct/local",json!({"step":"verify","action":"login","request":t["request"],"permit":"expired-login-permit"}),403).await;
    admin
        .post(
            "auth/direct/local",
            json!({"step":"begin","request":t["request"]}),
            400,
        )
        .await;
    assert_eq!(charged(&f).await, previous);
    let reply = admin
        .post(
            "auth/direct/local",
            json!({"step":"approve","request":t["request"],"ticket":review["ticket"]}),
            200,
        )
        .await;
    assert_eq!(reply["status"], "complete");
    let result = finish(&f, &local, &t, &reply, 200).await;
    let tokens = local
        .exchange(&f, result["code"].as_str().unwrap(), 200)
        .await;
    assert!(tokens.get("access_token").is_some());
    let t = begin(&f, &local, 200).await;
    let mut guest = f.browser();
    let review = guest
        .post(
            "auth/direct/local",
            json!({"step":"review","request":t["request"]}),
            200,
        )
        .await;
    let approved = guest
        .post(
            "auth/direct/local",
            json!({"step":"approve","request":t["request"],"ticket":review["ticket"]}),
            200,
        )
        .await;
    let step = |name: &str, mut data: Value| {
        data["step"] = json!(name);
        data["request"] = t["request"].clone();
        data["permit"] = approved["permit"].clone();
        data
    };
    let mut proof = guest
        .post(
            "auth/direct/local",
            step("verify", json!({"action":"register"})),
            200,
        )
        .await;
    if proof["stage"] == "click" {
        proof = guest
            .post(
                "auth/direct/local",
                step(
                    "solve",
                    json!({"action":"register","ticket":proof["ticket"]}),
                ),
                200,
            )
            .await;
    }
    assert_eq!(proof["stage"], "passed");
    let mut fields = registration("LocalDemo");
    fields["human_ticket"] = proof["ticket"].clone();
    let login = guest
        .post("auth/direct/local", step("register", fields), 200)
        .await;
    assert_eq!(login["status"], "signed_in");
    let receipt = guest
        .post(
            "auth/direct/local",
            step("continue", json!({"resume":login["resume"]})),
            200,
        )
        .await;
    assert_eq!(receipt["status"], "complete");
    let returned = finish(&f, &local, &t, &receipt, 200).await;
    let session = local
        .exchange(&f, returned["code"].as_str().unwrap(), 200)
        .await;
    assert_eq!(local.inspect(&f, &session).await["active"], true);
    let t = begin(&f, &local, 200).await;
    let mut guest = f.browser();
    let review = guest
        .post(
            "auth/direct/local",
            json!({"step":"review","request":t["request"]}),
            200,
        )
        .await;
    let granted = guest
        .post(
            "auth/direct/local",
            json!({"step":"approve","request":t["request"],"ticket":review["ticket"]}),
            200,
        )
        .await;
    assert!(granted["permit"].is_string());
    guest.post("auth/direct/local",json!({"step":"verify","request":t["request"],"permit":granted["permit"],"action":"login"}),200).await;
    sqlx::query("UPDATE clients SET enabled=false WHERE id=$1")
        .bind(&site.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert!(guest.request("POST","/api/v1/auth/direct/local",json!({"step":"verify","request":t["request"],"permit":granted["permit"],"action":"login"})).await.0.is_client_error());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn direct_admin_still_requires_otp_and_official_recovery() {
    let f = Instance::start().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    admin_verification::unlock(&mut admin, &otp).await;
    let site = app(&mut admin).await;
    let mut guest = f.browser();
    let t = begin(&f, &site, 200).await;
    let human = proof(&mut guest, &t, "login").await;
    let pending = step(
        &mut guest,
        &t,
        ORIGIN_APP,
        "login",
        json!({"login":"AdminDemo","password":PASSWORD,"human_ticket":human}),
        200,
    )
    .await;
    assert_eq!(pending["status"], "second");
    assert!(guest.get("session", 200).await["user"].is_null());
    step(
        &mut guest,
        &t,
        ORIGIN_APP,
        "second",
        json!({"ticket":pending["ticket"],"recovery_code":"not-supported"}),
        400,
    )
    .await;
    let otp = passkey_tests::fresh_otp(&f, 10001, &otp).await;
    let signed = step(
        &mut guest,
        &t,
        ORIGIN_APP,
        "second",
        json!({"ticket":pending["ticket"],"otp":otp}),
        200,
    )
    .await;
    assert_eq!(signed["status"], "signed_in");
    assert_eq!(guest.get("session", 200).await["user"]["id"], 10001);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn direct_related_origin_passkey_explicit_and_conditional() {
    use webauthn_authenticator_rs::{AuthenticatorBackend, softpasskey::SoftPasskey};
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let site = app(&mut admin).await;
    let mut person = f.browser();
    let user = person
        .post("auth/register", registration("KeySite"), 200)
        .await;
    let start = person
        .post("account/passkeys/start", json!({"password":PASSWORD}), 200)
        .await;
    let mut registration = start["options"]["publicKey"].clone();
    registration["authenticatorSelection"]["requireResidentKey"] = json!(false);
    let mut auth = SoftPasskey::new(true);
    let response = auth
        .perform_register(
            url::Url::parse(ORIGIN).unwrap(),
            serde_json::from_value(registration.clone()).unwrap(),
            60000,
        )
        .unwrap();
    let cred = json!(response)["rawId"].clone();
    person
        .post(
            "account/passkeys/finish",
            json!({"ticket":start["ticket"],"label":"Test","credential":response}),
            200,
        )
        .await;
    for conditional in [false, true] {
        let mut guest = f.browser();
        let t = begin(&f, &site, 200).await;
        let checked = step(
            &mut guest,
            &t,
            ORIGIN_APP,
            "verify",
            json!({"action":"login","conditional":conditional}),
            200,
        )
        .await;
        let (mut options, mut body) = if conditional {
            (
                checked["passkey"]["publicKey"].clone(),
                json!({"human_ticket":checked["ticket"]}),
            )
        } else {
            let start = step(
                &mut guest,
                &t,
                ORIGIN_APP,
                "passkey_start",
                json!({"human_ticket":checked["ticket"]}),
                200,
            )
            .await;
            (
                start["options"]["publicKey"].clone(),
                json!({"ticket":start["ticket"]}),
            )
        };
        assert_eq!(options["rpId"], "localhost");
        assert_eq!(options["userVerification"], "required");
        options["allowCredentials"] = json!([{"id":cred,"type":"public-key"}]);
        let mut assertion = json!(
            auth.perform_auth(
                url::Url::parse(ORIGIN_APP).unwrap(),
                serde_json::from_value(options).unwrap(),
                60000
            )
            .unwrap()
        );
        assertion["response"]["userHandle"] = registration["user"]["id"].clone();
        body["credential"] = assertion;
        let result = step(&mut guest, &t, ORIGIN_APP, "passkey_finish", body, 200).await;
        assert_eq!(result["status"], "signed_in");
        let session = guest.get("session", 200).await;
        assert_eq!(session["user"]["id"], user["user"]["id"]);
        assert_eq!(session["user"]["remembered"], true);
    }
    f.close().await;
}

async fn via_silent(f: &Instance, b: &Browser, site: &Site) -> Value {
    let t = start(f, site, 200).await;
    let answer = silent(b, &t, ORIGIN_APP, 200).await;
    let code = finish(f, site, &t, &answer, 200).await;
    site.exchange(f, code["code"].as_str().unwrap(), 200).await
}

async fn signout(f: &Instance, site: &Site, tokens: &Value, expected: u16) -> Value {
    protocol(
        &f.router,
        START,
        &site.auth,
        &[
            ("action", "logout"),
            ("ui", "custom"),
            ("redirect_uri", &site.callback),
            ("token", tokens["access_token"].as_str().unwrap_or_default()),
            (
                "id_token_hint",
                tokens["id_token"].as_str().unwrap_or_default(),
            ),
        ],
        expected,
    )
    .await
}

async fn confirm_signout(
    b: &Browser,
    t: &Value,
    origin: &str,
    confirmed: bool,
    status: u16,
) -> Value {
    let payload = json!({"request":t["request"],"confirmed":confirmed,
        "sdk":"dn7-id-browser","sdk_version":env!("CARGO_PKG_VERSION"),"protocol":1});
    let req = Request::post("/api/v1/auth/direct/logout")
        .header("origin", origin)
        .header("sec-fetch-site", "same-site")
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
        .body(Body::from(payload.to_string()))
        .unwrap();
    let r = b.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status().as_u16(), status);
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert!(
        !r.headers().contains_key("set-cookie"),
        "a delayed response must not replace a newer session"
    );
    if status == 200 {
        assert_eq!(r.headers()["access-control-allow-origin"], origin);
        assert_eq!(r.headers()["access-control-allow-credentials"], "true");
    }
    let body: Value =
        serde_json::from_slice(&to_bytes(r.into_body(), 4096).await.unwrap()).unwrap();
    if status == 200 {
        assert_eq!(body["status"], "complete");
        assert!(body["receipt"].is_string());
        assert_eq!(body.as_object().unwrap().len(), 2);
    }
    body
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn custom_logout_is_bound_to_the_initiating_session_and_receipt() {
    let f = Instance::start().await;
    let mut user = f.system_admin().await;
    let site = app(&mut user).await;
    let tokens = via_silent(&f, &user, &site).await;
    let t = signout(&f, &site, &tokens, 200).await;
    assert_eq!(t["ui"], "custom");
    assert!(t.get("frame").is_none());
    assert_eq!(t["origin"], ORIGIN_APP);
    confirm_signout(&user, &t, ORIGIN_APP, false, 400).await;
    confirm_signout(&user, &t, "https://drive.dn7.cn:8443", true, 403).await;
    confirm_signout(&f.browser(), &t, ORIGIN_APP, true, 403).await;
    user.post("embed/logout", json!({"request":t["request"]}), 400)
        .await;
    assert_eq!(site.inspect(&f, &tokens).await["active"], true);
    let done = confirm_signout(&user, &t, ORIGIN_APP, true, 200).await;
    assert_eq!(site.inspect(&f, &tokens).await["active"], false);
    let retry = confirm_signout(&user, &t, ORIGIN_APP, true, 200).await;
    assert_eq!(retry, done);
    let result = finish(&f, &site, &t, &done, 200).await;
    assert_eq!(
        result,
        json!({"action":"logout","ended":true,"reason":"signed_out"})
    );
    finish(&f, &site, &t, &done, 400).await;
    confirm_signout(&user, &t, ORIGIN_APP, true, 400).await;
    let retry = signout(&f, &site, &tokens, 200).await;
    let already = confirm_signout(&user, &retry, ORIGIN_APP, true, 200).await;
    assert_eq!(
        finish(&f, &site, &retry, &already, 200).await["reason"],
        "already_ended"
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM audit WHERE action='app.logout' AND target=$1 AND detail->>'origin'=$2")
        .bind(&site.id).bind(ORIGIN_APP).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(count, 1);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn custom_logout_preserves_a_different_session_and_rechecks_the_grant() {
    let f = Instance::start().await;
    let mut user = f.system_admin().await;
    let site = app(&mut user).await;
    let tokens = via_silent(&f, &user, &site).await;
    let mut different = f.browser();
    different
        .post("auth/register", registration("FreshLogin"), 200)
        .await;
    let t = signout(&f, &site, &tokens, 200).await;
    let changed = confirm_signout(&different, &t, ORIGIN_APP, true, 200).await;
    assert_eq!(
        finish(&f, &site, &t, &changed, 200).await,
        json!({"action":"logout","ended":false,"reason":"session_changed"})
    );
    assert_eq!(
        different.get("session", 200).await["user"]["username"],
        "FreshLogin"
    );
    assert_eq!(site.inspect(&f, &tokens).await["active"], true);
    let t = signout(&f, &site, &tokens, 200).await;
    sqlx::query("DELETE FROM access_tokens WHERE client_id=$1")
        .bind(&site.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    confirm_signout(&user, &t, ORIGIN_APP, true, 403).await;
    signout(&f, &site, &tokens, 401).await;
    assert!(user.get("session", 200).await["user"].is_object());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn browser_protocol_is_mandatory_only_for_sdk_calls() {
    let f = Instance::start().await;
    let mut user = f.system_admin().await;
    let site = app(&mut user).await;
    let token = json!({"request":"X".repeat(43)});
    for (path, t) in [
        ("/api/v1/auth/direct/logout", token),
        ("/api/v1/auth/silent", start(&f, &site, 200).await),
        ("/api/v1/auth/direct", begin(&f, &site, 200).await),
    ] {
        let request = Request::post(path)
            .header("origin", ORIGIN_APP)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"request":t["request"],"step":"begin"}).to_string(),
            ))
            .unwrap();
        let r = user.router.clone().oneshot(request).await.unwrap();
        assert_eq!(r.status(), 400);
        assert_eq!(
            r.headers().get("access-control-allow-origin").unwrap(),
            ORIGIN_APP
        );
        assert_eq!(
            r.headers().get("access-control-allow-credentials").unwrap(),
            "true"
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(r.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"], "sdk_required");
    }
    let external = Site::register(&mut user, app_config("authorized")).await;
    signout(&f, &external, &Value::Null, 401).await;
    f.close().await;
}
