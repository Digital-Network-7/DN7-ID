use super::*;

async fn app(admin: &mut Browser) -> Site {
    Site::register(admin,json!({"app_type":"internal","product":"DN7","name":"Drive",
       "home":ORIGIN_APP,"callbacks":[format!("{ORIGIN_APP}/return"),"https://drive.dn7.cn:8443/done","https://other.example.org/done"],"enabled":true})).await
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
    admin
        .post(
            "auth/direct/local",
            json!({"step":"begin","request":t["request"]}),
            400,
        )
        .await;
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
