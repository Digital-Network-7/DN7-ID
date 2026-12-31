use dn7_id::{Config, State, app};
include!("support/local.rs");
#[path = "support/admin_verification.rs"]
mod admin_verification;
impl Instance {
    async fn system_admin(&self) -> Browser {
        let (mut admin, otp) = self.enrolled_system_admin().await;
        admin_verification::unlock(&mut admin, &otp).await;
        admin
    }
    async fn start() -> Self {
        Self::configured(|_| {}).await
    }
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn account_lifecycle() {
    let f = Instance::start().await;
    let mut person = f.browser();
    assert_eq!(person.get("session", 200).await["setup_required"], true);
    person
        .post("auth/register", registration("FirstOne"), 403)
        .await;
    let mut admin = f.system_admin().await;
    admin.get("admin/overview", 200).await;
    let user = person
        .post("auth/register", registration("NorthernSky"), 200)
        .await;
    let id = user["user"]["id"].as_i64().unwrap();
    assert!((10100..=99999).contains(&id));
    assert_eq!(person.get("session", 200).await["user"]["id"], id);
    person.get("admin/overview", 403).await;
    person
        .post("account/profile", json!({"nickname":"新昵称"}), 200)
        .await;
    assert_eq!(
        person.get("session", 200).await["user"]["nickname"],
        "新昵称"
    );
    let mut other = f.browser();
    other
        .post("auth/register", registration("nOrthernSky"), 409)
        .await;
    let login = other
        .post(
            "auth/login",
            json!({"login":"northernsky","password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(login["status"], "ok");
    assert_eq!(person.get("session", 200).await["user"]["id"], id);
    assert_eq!(
        other.get("account/devices", 200).await["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_ne!(user["user"]["current"], login["user"]["current"]);
    other
        .post(
            "auth/login",
            json!({"login":"northernsky","password":PASSWORD}),
            409,
        )
        .await;
    other
        .post(
            "account/username",
            json!({"username":"NewNorth","password":PASSWORD}),
            200,
        )
        .await;
    other
        .post(
            "account/username",
            json!({"username":"OtherNorth","password":PASSWORD}),
            409,
        )
        .await;
    other.post("auth/logout", json!({}), 200).await;
    other
        .post(
            "auth/login",
            json!({"login":"NorthernSky","password":PASSWORD}),
            401,
        )
        .await;
    other
        .post(
            "auth/login",
            json!({"login":id.to_string(),"password":PASSWORD}),
            200,
        )
        .await;
    other
        .post(
            "account/delete",
            json!({"password":PASSWORD,"confirm":true}),
            200,
        )
        .await;
    assert!(other.get("session", 200).await["user"].is_null());
    let restore = other
        .post(
            "auth/login",
            json!({"login":"NewNorth","password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(restore["status"], "restore");
    other
        .post("auth/restore", json!({"ticket":restore["ticket"]}), 200)
        .await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn account_security() {
    let f = Instance::start().await;
    let _admin = f.system_admin().await;
    let mut user = f.browser();
    let result = user
        .post("auth/register", registration("Feather21"), 200)
        .await;
    let id = result["user"]["id"].as_i64().unwrap();
    let devices = user.get("account/devices", 200).await;
    assert_eq!(devices["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        user.get("account/history", 200).await["items"][0]["action"],
        "login"
    );
    let t = user
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let generator = totp_rs::TOTP::from_url(t["uri"].as_str().unwrap()).unwrap();
    let code = generator.generate_current().unwrap();
    user.post(
        "account/totp/finish",
        json!({"ticket":t["ticket"],"otp":code}),
        200,
    )
    .await;
    user.post("auth/logout", json!({}), 200).await;
    let auth = user
        .post(
            "auth/login",
            json!({"login":"Feather21","password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(auth["status"], "second");
    assert!(user.get("session", 200).await["user"].is_null());
    let used = user
        .post(
            "auth/second",
            json!({"ticket":auth["ticket"],"otp":code}),
            401,
        )
        .await;
    assert_eq!(used["reason"], "otp_used");
    sqlx::query("UPDATE users SET totp_counter=-1 WHERE id=$1")
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    user.post(
        "auth/second",
        json!({"ticket":auth["ticket"],"otp":generator.generate_current().unwrap()}),
        200,
    )
    .await;
    assert_eq!(user.get("session", 200).await["user"]["id"], id);
    let uri=user.post("account/passkeys/start",json!({"password":PASSWORD,"otp":generator.generate((chrono::Utc::now().timestamp()+30) as u64)}),200).await;
    assert!(
        uri["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .len()
            > 12
    );
    let mut second = f.browser();
    second
        .post("auth/register", registration("WhiteStorm"), 200)
        .await;
    let pw = "RiverStone.2026!";
    second
        .post(
            "account/password",
            json!({"password":PASSWORD,"new_password":pw,"confirm":pw}),
            200,
        )
        .await;
    assert!(second.get("session", 200).await["user"].is_null());
    second
        .post(
            "auth/login",
            json!({"login":"WhiteStorm","password":pw}),
            200,
        )
        .await;
    second
        .post("account/exit", json!({"target":"all"}), 200)
        .await;
    assert!(second.get("session", 200).await["user"].is_null());
    f.close().await;
}

async fn protocol(r: &Router, path: &str, auth: &str, form: &[(&str, &str)], expect: u16) -> Value {
    let method = if form.is_empty() { "GET" } else { "POST" };
    let req = Request::builder()
        .uri(path)
        .method(method)
        .header("authorization", auth)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(serde_urlencoded::to_string(form).unwrap()))
        .unwrap();
    let response = r.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status().as_u16(), expect, "{path}");
    serde_json::from_slice(&to_bytes(response.into_body(), 100_000).await.unwrap()).unwrap()
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn private_app_grant_and_revocation() {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use sha2::{Digest, Sha256};
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut employee = f.browser();
    let uid = employee
        .post("auth/register", registration("Employee1"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let group = roles::create(&mut admin, "运营组").await;
    let gid = group["id"].as_str().unwrap();
    let redirect = "https://dist.example.org/callback";
    let spec = json!({"app_type":"internal","service_key":"dist","name":"管理端","environment":"production","policy":"any","groups":[gid],"enabled":true,"home":"https://dist.example.org/","callbacks":[redirect]});
    let client = admin.post("admin/apps", spec.clone(), 200).await;
    let cid = client["id"].as_str().unwrap();
    let secret = client["secret"].as_str().unwrap();
    let config = admin.get("admin/apps", 200).await;
    assert!(!config.to_string().contains(secret));
    let auth = format!("Basic {}", STANDARD.encode(format!("{cid}:{secret}")));
    let verifier = "8FbKjzQ4hXUVt2Pucb0Yxn7dgq_7sB15G0fVK7qcf8o";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let params = [
        ("client_id", cid),
        ("redirect_uri", redirect),
        ("scope", "openid profile email registered"),
        ("response_type", "code"),
        ("state", "application_state"),
        ("nonce", "login_nonce"),
        ("code_challenge_method", "S256"),
        ("code_challenge", &challenge),
    ];
    let path = format!(
        "/oauth/authorize?{}",
        serde_urlencoded::to_string(params).unwrap()
    );
    let begin = || async {
        let r = f
            .router
            .clone()
            .oneshot(Request::get(&path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(r.status().is_redirection());
        r.headers()["location"]
            .to_str()
            .unwrap()
            .split_once("request=")
            .unwrap()
            .1
            .to_owned()
    };
    assert_eq!(config["items"][0]["policy"], "open");
    assert_eq!(config["items"][0]["groups"], json!([]));
    assert_eq!(employee.get("session", 200).await["user"]["id"], uid);
    admin
        .post("admin/groups/member", json!({"id":gid,"user_id":uid}), 200)
        .await;
    let r = begin().await;
    let result = employee.post("authorize", json!({"request":r}), 200).await;
    assert_eq!(result["status"], "redirect");
    let callback = url::Url::parse(result["redirect"].as_str().unwrap()).unwrap();
    let code = callback
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let body = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect),
        ("code_verifier", verifier),
    ];
    let tokens = protocol(&f.router, "/oauth/token", &auth, &body, 200).await;
    let mut token = tokens["access_token"].as_str().unwrap();
    let key = protocol(&f.router, "/oauth/jwks", "", &[], 200).await["keys"][0].clone();
    let decoder = jsonwebtoken::DecodingKey::from_rsa_components(
        key["n"].as_str().unwrap(),
        key["e"].as_str().unwrap(),
    )
    .unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_audience(&[cid]);
    validation.set_issuer(&[ORIGIN]);
    let claims =
        jsonwebtoken::decode::<Value>(tokens["id_token"].as_str().unwrap(), &decoder, &validation)
            .unwrap()
            .claims;
    assert_eq!(claims["sub"], uid.to_string());
    assert_eq!(claims["nonce"], "login_nonce");
    let info = protocol(
        &f.router,
        "/oauth/userinfo",
        &format!("Bearer {token}"),
        &[],
        200,
    )
    .await;
    assert_eq!(info["groups"][0]["id"], gid);
    assert!(info["email"].is_null());
    assert!(info["registered_at"].is_string());
    employee
        .post(
            "account/revoke",
            json!({"client_id":cid,"scope":"registered"}),
            403,
        )
        .await;
    let info = protocol(
        &f.router,
        "/oauth/userinfo",
        &format!("Bearer {token}"),
        &[],
        200,
    )
    .await;
    assert_eq!(info["groups"], json!([{"id":gid,"name":"运营组"}]));
    assert!(info["registered_at"].is_string());
    assert_eq!(
        protocol(
            &f.router,
            "/oauth/introspect",
            &auth,
            &[("token", token)],
            200
        )
        .await["active"],
        true
    );
    let data = json!({"section":"security","return_uri":redirect,"state":"back1"});
    let request = Request::post("/api/v1/app/account-link")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(data.to_string()))
        .unwrap();
    let reply = f.router.clone().oneshot(request).await.unwrap();
    assert_eq!(reply.status(), 200, "account link");
    let link: Value =
        serde_json::from_slice(&to_bytes(reply.into_body(), 2048).await.unwrap()).unwrap();
    let place = url::Url::parse(link["url"].as_str().unwrap()).unwrap();
    assert_eq!(place.path(), "/account/security");
    let key = place
        .query_pairs()
        .find(|(key, _)| key == "from")
        .unwrap()
        .1
        .into_owned();
    let back = employee
        .post("account/return", json!({"ticket":key}), 200)
        .await;
    assert!(back["url"].as_str().unwrap().starts_with(redirect));
    assert!(back["url"].as_str().unwrap().contains("state=back1"));
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let idle = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
        "SELECT last_seen FROM sessions WHERE user_id=$1",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    let renewed = protocol(
        &f.router,
        "/oauth/token",
        &auth,
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
        200,
    )
    .await;
    assert!(renewed["refresh_token"] != tokens["refresh_token"]);
    assert!(renewed["access_token"] != tokens["access_token"]);
    assert!(renewed["scope"].as_str().unwrap().contains("groups"));
    assert!(renewed["scope"].as_str().unwrap().contains("registered"));
    assert_eq!(
        protocol(
            &f.router,
            "/oauth/introspect",
            &auth,
            &[("token", token)],
            200
        )
        .await["active"],
        false
    );
    token = renewed["access_token"].as_str().unwrap();
    assert_eq!(
        idle,
        sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
            "SELECT last_seen FROM sessions WHERE user_id=$1"
        )
        .bind(uid)
        .fetch_one(&f.state.pool)
        .await
        .unwrap()
    );
    // An internal app can request another optional field without a consent screen.
    let mut extra = params.to_vec();
    extra.retain(|(k, _)| *k != "scope");
    extra.extend([("scope", "openid contacts.read"), ("prompt", "none")]);
    let callback = oidc_contract::navigate(&employee, "/oauth/authorize", false, &extra).await;
    assert!(
        callback.headers()["location"]
            .to_str()
            .unwrap()
            .contains("code=")
    );
    let delivery = protocol(&f.router, "/oauth/events", &auth, &[], 200).await;
    assert_eq!(delivery["items"][0]["type"], "grant.changed");
    let event = delivery["items"][0]["id"].as_str().unwrap();
    protocol(
        &f.router,
        "/oauth/events",
        &auth,
        &[("event_id", event)],
        200,
    )
    .await;
    assert!(
        protocol(&f.router, "/oauth/events", &auth, &[], 200).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let other = admin
        .post("admin/groups", json!({"name":"管理组"}), 200)
        .await;
    let mut change = spec.clone();
    change["id"] = json!(cid);
    change["policy"] = json!("all");
    change["groups"] = json!([gid, other["id"]]);
    let sizing = admin.post("admin/apps/preview", change.clone(), 200).await;
    assert_eq!(sizing["lost"], 0);
    change["preview"] = sizing["preview"].clone();
    admin.post("admin/apps", change, 200).await;
    let check = protocol(
        &f.router,
        "/oauth/introspect",
        &auth,
        &[("token", token)],
        200,
    )
    .await;
    assert_eq!(check["active"], true);
    let events = protocol(&f.router, "/oauth/events", &auth, &[], 200).await;
    assert_eq!(events["items"], json!([]));
    admin
        .post(
            "admin/groups/member",
            json!({"id":other["id"],"user_id":uid}),
            200,
        )
        .await;
    let current = protocol(
        &f.router,
        "/oauth/introspect",
        &auth,
        &[("token", token), ("activity", "true")],
        200,
    )
    .await;
    assert_eq!(current["active"], true);
    assert_eq!(current["sub"], uid.to_string());
    assert!(current["scope"].as_str().unwrap().contains("groups"));
    admin
        .post(
            "admin/groups/member",
            json!({"id":gid,"user_id":uid,"remove":true}),
            200,
        )
        .await;
    let after = protocol(
        &f.router,
        "/oauth/introspect",
        &auth,
        &[("token", token)],
        200,
    )
    .await;
    assert_eq!(after["active"], true);
    assert_eq!(after["groups"].as_array().unwrap().len(), 1);
    assert_eq!(after["groups"][0]["id"], other["id"]);
    assert_eq!(employee.get("session", 200).await["user"]["id"], uid);
    let silent = f
        .router
        .clone()
        .oneshot(
            Request::get(format!("{path}&prompt=none&dn7_watch=true"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let next = url::Url::parse(silent.headers()["location"].to_str().unwrap()).unwrap();
    let watch = next
        .query_pairs()
        .find(|(key, _)| key == "dn7_watch")
        .unwrap()
        .1
        .into_owned();
    assert!(!next.query_pairs().any(|(k, _)| k == "code"));
    let mut guest = f.browser();
    let (name, value) = silent.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap();
    guest.cookies.insert(name.to_string(), value.to_string());
    let before = protocol(&f.router, "/oauth/watch", &auth, &[("watch", &watch)], 200).await;
    assert_eq!(before, json!({"changed":false}));
    guest
        .post("auth/register", registration("SkyBlue3"), 200)
        .await;
    let changed = protocol(&f.router, "/oauth/watch", &auth, &[("watch", &watch)], 200).await;
    assert_eq!(changed, json!({"changed":true}));
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn administration() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut person = f.browser();
    let uid = person
        .post("auth/register", registration("TestSunrise"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let people = admin.get("admin/users?q=TestSunrise", 200).await;
    assert_eq!(people["items"][0]["id"], uid);
    let detail = admin.get(&format!("admin/users/{uid}"), 200).await;
    assert_eq!(detail["user"]["nickname"], "测试用户");
    admin
        .post(
            "admin/users/change",
            json!({"id":uid,"action":"rename","nickname":"新名字"}),
            400,
        )
        .await;
    admin
        .post(
            "admin/users/change",
            json!({"id":uid,"action":"rename","nickname":"新名字","reason":"用户请求"}),
            200,
        )
        .await;
    assert_eq!(
        person.get("session", 200).await["user"]["nickname"],
        "新名字"
    );
    let mut f1 = json!({"name":"站点","environment":"production","enabled":true,"policy":"open","home":"https://example.org","callbacks":["https://example.org/sso"]});
    let c = admin.post("admin/apps", f1.clone(), 200).await;
    f1["id"] = c["id"].clone();
    f1["enabled"] = json!(false);
    let p = admin.post("admin/apps/preview", f1.clone(), 200).await;
    assert_eq!(p["lost"], 2);
    f1["preview"] = p["preview"].clone();
    admin.post("admin/apps", f1, 200).await;
    admin
        .post(
            "admin/apps/change",
            json!({"id":c["id"],"action":"resume"}),
            200,
        )
        .await;
    admin
        .post(
            "admin/apps/change",
            json!({"id":c["id"],"action":"rotate"}),
            200,
        )
        .await;
    admin
        .post(
            "admin/apps/change",
            json!({"id":c["id"],"action":"delete","confirm":true,"name":"站点"}),
            200,
        )
        .await;
    admin
        .post(
            "admin/users/change",
            json!({"id":uid,"action":"ban","reason":"账号请求暂停"}),
            200,
        )
        .await;
    assert!(person.get("session", 200).await["user"].is_null());
    admin
        .post(
            "admin/users/change",
            json!({"id":uid,"action":"unban","reason":"已核实"}),
            200,
        )
        .await;
    person
        .post(
            "auth/login",
            json!({"login":"TestSunrise","password":PASSWORD}),
            200,
        )
        .await;
    let timeline = admin.get(&format!("admin/users/{uid}"), 200).await;
    assert_eq!(timeline["user"]["bans"][0]["action"], "admin.user.unban");
    assert_eq!(timeline["user"]["bans"][1]["reason"], "账号请求暂停");
    sqlx::query(
        "INSERT INTO audit(user_id,action) SELECT $1,'profile.nickname' FROM generate_series(1,31)",
    )
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();
    let first = person.get("account/history", 200).await;
    assert_eq!(first["items"].as_array().unwrap().len(), 30);
    assert_eq!(first["more"], true);
    let second = person.get("account/history?page=2", 200).await;
    assert_eq!(second["page"], 2);
    assert!(!second["items"].as_array().unwrap().is_empty());
    assert_eq!(person.get("account/grants", 200).await["more"], false);
    assert_eq!(admin.get("admin/jobs", 200).await["page"], 1);
    assert_eq!(admin.get("admin/appeals", 200).await["page"], 1);
    let log = admin.get("admin/audit?view=admin", 200).await;
    assert!(log["items"].as_array().unwrap().len() >= 3);
    admin.get("admin/settings", 200).await;
    f.close().await
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn pending_deletion_is_final_only_after_grace() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut person = f.browser();
    let id = person
        .post("auth/register", registration("ToRemove"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let client=admin.post("admin/apps",json!({"app_type":"internal","name":"销户回执","service_key":"notes","home":"https://notes.example.org/","callbacks":["https://notes.example.org/cb"],"policy":"open","enabled":true}),200).await;
    let client_id = client["id"].as_str().unwrap();
    sqlx::query("INSERT INTO grants(user_id,client_id) VALUES($1,$2)")
        .bind(id)
        .bind(client_id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    person
        .post(
            "account/delete",
            json!({"password":PASSWORD,"confirm":true}),
            200,
        )
        .await;
    admin.post("admin/jobs/run", json!({}), 200).await;
    let info = admin.get(&format!("admin/users/{id}"), 200).await;
    assert_eq!(info["user"]["username"], "ToRemove");
    sqlx::query("UPDATE users SET deleting_at=now()-interval '16 days' WHERE id=$1")
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    admin.post("admin/jobs/run", json!({}), 200).await;
    let count=sqlx::query_scalar::<_,i64>("SELECT count(*) FROM users WHERE id=$1 AND removed_at IS NOT NULL AND email IS NULL AND username IS NULL AND password_hash IS NULL").bind(id).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(count, 1);
    person
        .post("auth/register", registration("ToRemove"), 409)
        .await;
    use base64::Engine;
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{client_id}:{}",
            client["secret"].as_str().unwrap()
        ))
    );
    let notice = protocol(&f.router, "/oauth/events", &basic, &[], 200).await;
    assert_eq!(notice["items"][0]["type"], "account.removed");
    let eid = notice["items"][0]["id"].as_str().unwrap();
    let record = [("event_id", eid), ("result", "anonymized")];
    protocol(&f.router, "/oauth/events", &basic, &record, 200).await;
    protocol(&f.router, "/oauth/events", &basic, &record, 200).await;
    let report = admin.get("admin/jobs", 200).await;
    let job = report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|job| job["id"] == eid)
        .unwrap();
    assert_eq!(job["result"], "anonymized");
    let logs = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM audit WHERE user_id=$1 AND action='account.cleanup_report'",
    )
    .bind(id)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(logs, 1);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn recovery_request_is_private_and_appeals_are_logged() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut user = f.browser();
    let r = user
        .post("auth/forgot", json!({"login":"NoEmailUser"}), 200)
        .await;
    assert!(r.get("email").is_none());
    let request = json!({"contact":"test@example.org","login":"LostName","reason":"原设备丢失，申请验证身份并找回。"});
    user.post("auth/appeal", request.clone(), 400).await;
    user.post("auth/appeal/start", request, 503).await;
    user.get("admin/appeals", 401).await;
    assert!(
        admin.get("admin/appeals", 200).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn routine_service_contract() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut user = f.browser();
    assert_eq!(
        user.call("GET", "/healthz", Value::Null, 200).await["status"],
        "ok"
    );
    let meta = user
        .call("GET", "/.well-known/openid-configuration", Value::Null, 200)
        .await;
    assert_eq!(meta["issuer"], ORIGIN);
    let groups = admin.get("admin/groups", 200).await;
    assert_eq!(groups["items"].as_array().unwrap().len(), 2);
    let uid = user
        .post("auth/register", registration("Riverside"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let id = admin
        .post("admin/groups", json!({"name":"测试分组"}), 200)
        .await["id"]
        .clone();
    admin.post("admin/groups/member",json!({"id":id,"user_id":uid,"expires_at":(chrono::Utc::now()+chrono::Duration::hours(1))}),200).await;
    let status = admin.get("admin/jobs", 200).await;
    assert!(status["items"].is_array());
    let rows = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM audit WHERE user_id=$1 AND action='login'",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(rows, 1);
    sqlx::query("UPDATE sessions SET last_seen=now()-interval '8 days' WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let expired = user.get("session", 200).await;
    assert!(expired["user"].is_null());
    assert_eq!(expired["forced"], false);
    user.post("session/activity", json!({}), 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn static_pages_and_protocol_errors_are_distinct() {
    let f = Instance::start().await;
    for route in [
        "/",
        "/account/profile",
        "/docs",
        "/docs?type=authorized",
        "/docs?type=internal",
        "/docs/other",
        "/admin/docs",
        "/admin/users",
        "/authorize?request=unused",
    ] {
        let r = f
            .router
            .clone()
            .oneshot(Request::get(route).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{route}");
        let docs = matches!(
            route,
            "/docs" | "/docs?type=authorized" | "/docs?type=internal"
        );
        let (frame, ancestor) = if docs {
            ("SAMEORIGIN", "frame-ancestors 'self'")
        } else {
            ("DENY", "frame-ancestors 'none'")
        };
        assert_eq!(r.headers()["x-frame-options"], frame, "{route}");
        let csp = r.headers()["content-security-policy"].to_str().unwrap();
        let images = csp
            .split(';')
            .find(|s| s.trim().starts_with("img-src "))
            .unwrap();
        assert!(
            !images
                .split_whitespace()
                .any(|src| matches!(src, "https:" | "*"))
        );
        assert!(
            csp.split(';').any(|rule| rule.trim() == ancestor),
            "{route}"
        );
        assert!(
            r.headers()["content-type"]
                .to_str()
                .unwrap()
                .contains("text/html")
        );
    }
    let mut user = f.browser();
    let r = user.get("unregistered", 404).await;
    assert_eq!(r["error"], "not_found");
    f.close().await;
}

fn local_run(f: &Instance, folder: &std::path::Path, action: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_dn7-id"));
    cmd.arg(action)
        .env("DN7_SECRETS", folder.join("keys.json"))
        .env("DATABASE_URL", &f.state.cfg.database)
        .env("REDIS_URL", &f.state.cfg.redis)
        .env("DN7_ISSUER", ORIGIN)
        .env_remove("DATABASE_URL_FILE")
        .env_remove("REDIS_URL_FILE")
        .env_remove("SMTP_HOST")
        .env_remove("DN7_BLOCKLIST")
        .env_remove("DN7_TRUSTED_PROXY")
        .env("DN7_SYSTEM_ADMIN_FILE", folder.join("recovery.json"))
        .stdin(std::process::Stdio::null());
    cmd
}
fn case_dir() -> std::path::PathBuf {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".local/tmp")
        .join(Uuid::new_v4().simple().to_string());
    std::fs::create_dir_all(&base).unwrap();
    base
}

struct ServiceChild(std::process::Child);
impl Drop for ServiceChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis, built web assets"]
async fn binary_http_and_operator_recovery() {
    use std::{io::Write, process::Stdio};
    let f = Instance::start().await;
    let dir = case_dir();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let origin = format!("http://localhost:{}", addr.port());
    let run = |action| {
        let mut c = local_run(&f, &dir, action);
        c.env("DN7_BIND", addr.to_string())
            .env("DN7_ISSUER", &origin)
            .env("DN7_ASSETS", "web/dist");
        c
    };
    assert!(run("init").output().unwrap().status.success());
    assert!(!run("init").output().unwrap().status.success());
    assert!(run("migrate").output().unwrap().status.success());
    drop(socket);
    let child = ServiceChild(
        run("serve")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    for _ in 0..120 {
        if http.get(format!("{origin}/healthz")).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(run("healthcheck").output().unwrap().status.success());
    let page = http
        .get(format!("{origin}/account/security"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 200);
    assert!(page.headers().contains_key("x-request-id"));
    let html = page.text().await.unwrap();
    let asset = html
        .split("src=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(asset.starts_with("/assets/"));
    let bundle = http.get(format!("{origin}{asset}")).send().await.unwrap();
    assert!(
        bundle.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert!(
        bundle.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let missing = http
        .get(format!("{origin}/assets/absent.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    assert!(
        !missing.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let material: Value =
        serde_json::from_slice(&std::fs::read(dir.join("keys.json")).unwrap()).unwrap();
    let post = |path: &str| {
        http.post(format!("{origin}/api/v1/{path}"))
            .header("origin", &origin)
            .header("x-dn7-request", "1")
    };
    let first: Value = post("auth/setup")
        .json(&json!({"bootstrap":material["bootstrap"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let otp = totp_rs::TOTP::from_url(first["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    let mut data = registration("Rainfield");
    data["ticket"] = first["ticket"].clone();
    data["otp"] = json!(otp);
    let registered = post("auth/register").json(&data).send().await.unwrap();
    assert_eq!(registered.status(), 200);
    let cookie = registered.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(
        !registered.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Domain=")
    );
    let session = || {
        http.get(format!("{origin}/api/v1/session"))
            .header("cookie", &cookie)
    };
    assert_eq!(
        session()
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["user"]["id"],
        10001
    );
    let op = run("system-admin-recovery").output().unwrap();
    assert!(op.status.success(), "system_admin recovery begin");
    assert!(
        !run("system-admin-recovery")
            .output()
            .unwrap()
            .status
            .success(),
        "no recovery file overwrite"
    );
    let local: Value =
        serde_json::from_slice(&std::fs::read(dir.join("recovery.json")).unwrap()).unwrap();
    let otp = totp_rs::TOTP::from_url(local["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    let mut confirm = run("system-admin-confirm")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    writeln!(confirm.stdin.take().unwrap(), "{otp}").unwrap();
    assert!(confirm.wait().unwrap().success());
    assert!(!dir.join("recovery.json").exists());
    let after = session()
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(after["user"].is_null());
    assert_eq!(after["forced"], true);
    let verify = post("auth/verify/start")
        .header("user-agent", "DN7 integration desktop")
        .json(&json!({"action":"login"}))
        .send()
        .await
        .unwrap();
    let browser = verify.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let passed = verify.json::<Value>().await.unwrap();
    assert_eq!(passed["stage"], "passed");
    let result = post("auth/login")
        .header("user-agent", "DN7 integration desktop")
        .header("cookie", browser)
        .json(&json!({"login":"Rainfield","password":PASSWORD,"human_ticket":passed["ticket"]}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(result["status"], "second");
    let seen=sqlx::query_scalar::<_,i64>("SELECT count(*) FROM audit WHERE action IN ('maintenance.system_admin_requested','security.recovered') AND user_id=10001").fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(seen, 2);
    drop(child);
    std::fs::remove_file(dir.join("keys.json")).unwrap();
    f.close().await;
}

#[cfg(unix)]
#[test]
fn identity_permissions_protect_reads_and_rotation() {
    use std::os::unix::fs::PermissionsExt;
    let dir = case_dir().join("new").join("private");
    let path = dir.join("identity.json");
    Config::initialize(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let read = || Config::local_files(&path, "db".into(), "redis".into(), ORIGIN.into());
    for mode in [0o600, 0o400, 0o640, 0o644, 0o604, 0o620, 0o444] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            read().is_ok(),
            matches!(mode, 0o600 | 0o400),
            "mode {mode:o}"
        );
        if mode & 0o077 != 0 {
            assert!(Config::rotate_signing(&path, false).is_err());
        }
    }
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn deployment_material_is_separate_and_non_overwriting() {
    let dir = case_dir().join("private");
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_dn7-id"))
            .arg("prepare-compose")
            .env("DN7_DEPLOY_DIR", &dir)
            .output()
            .unwrap()
    };
    let r = run();
    assert!(r.status.success(), "prepare-compose");
    let read = |name| std::fs::read_to_string(dir.join(name)).unwrap();
    let service = read("database-url");
    assert!(service.contains("dn7_runtime:"));
    assert!(!dir.join("backup-url").exists() && !read("init.sql").contains("dn7_backup"));
    assert!(read("migration-url").contains("dn7_app:"));
    assert_ne!(read("pg-app"), read("pg-runtime"));
    let db = url::Url::parse(service.trim()).unwrap();
    assert!(db.password().is_some());
    assert!(!read("init.sql").contains(db.password().unwrap()));
    assert!(!read("redis.conf").contains(db.password().unwrap()));
    assert!(r.stdout.len() < 300 && r.stderr.is_empty());
    assert!(read("blocklist.sha256").is_empty());
    let private = read("identity.json");
    assert!(!run().status.success());
    assert!(read("identity.json") == private);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [
            "",
            "identity.json",
            "database-url",
            "migration-url",
            "redis-url",
        ] {
            assert_eq!(
                std::fs::metadata(dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
    }
    for file in std::fs::read_dir(&dir).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    std::fs::remove_dir(&dir).unwrap();
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL, Redis and psql"]
async fn initial_sql_runtime_role_and_oidc() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let f = Instance::start().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let db = format!("dn7test_{suffix}");
    let service = format!("app_{suffix}");
    // PostgreSQL roles are cluster-wide. Isolate the dn7_runtime login per test.
    let runtime = format!("dn7_runtime_{suffix}");
    let dir = case_dir();
    let private = dir.join("private");
    assert!(
        local_run(&f, &dir, "prepare-compose")
            .env("DN7_DEPLOY_DIR", &private)
            .output()
            .unwrap()
            .status
            .success()
    );
    let read = |path: &str| std::fs::read_to_string(private.join(path)).unwrap();
    let root = url::Url::parse(&f.state.cfg.database).unwrap();
    sqlx::query(&format!("CREATE DATABASE {db}"))
        .execute(&f.root)
        .await
        .unwrap();
    // pg_read_file runs on the server. CI exposes this directory read-only at
    // the same path, never the whole host directory with the identity keys.
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local/pg-init-fixtures");
    std::fs::create_dir_all(&fixtures).unwrap();
    let inputs = ["pg-app", "pg-runtime"].map(|name| {
        let dest = fixtures.join(format!("{suffix}-{name}"));
        std::fs::hard_link(private.join(name), &dest).unwrap();
        dest
    });
    let sql = read("init.sql")
        .replace("dn7id", &db)
        .replace("dn7_app", &service)
        .replace("dn7_runtime", &runtime)
        .replace(
            "/run/secrets/",
            &format!("{}/{suffix}-", fixtures.display()),
        );
    let mut psql = Command::new(std::env::var("DN7_PSQL").unwrap_or_else(|_| "psql".into()));
    let mut child = psql
        .env("PGHOST", root.host_str().unwrap())
        .env("PGPORT", root.port().unwrap_or(5432).to_string())
        .env("PGDATABASE", &db)
        .env("PGUSER", root.username())
        .env("PGPASSWORD", root.password().unwrap())
        .args(["-X", "-w", "-q", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(sql.as_bytes())
        .unwrap();
    let status = child.wait().unwrap();
    for path in inputs {
        std::fs::remove_file(path).unwrap();
    }
    assert!(status.success(), "container init SQL");
    let login = |role: &str, file: &str| {
        let mut url = root.clone();
        url.set_username(role).unwrap();
        url.set_password(Some(&read(file))).unwrap();
        url.set_path(&db);
        url.to_string()
    };
    let mut cfg = Config::development(
        login(&service, "pg-app"),
        f.state.cfg.redis.clone(),
        ORIGIN.into(),
    )
    .unwrap();
    cfg.namespace = db.clone();
    let state = State::connect(cfg).await.unwrap();
    let public_exec = |name: &str| {
        sqlx::query_scalar::<_,bool>(
        "SELECT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE p.pronamespace='public'::regnamespace AND p.proname=$1 AND a.grantee=0 AND a.privilege_type='EXECUTE')"
    ).bind(name.to_owned()).fetch_one(&state.pool)
    };
    let init_protected = !public_exec("dn7_operator").await.unwrap();
    // Simulate an earlier installation with the old function defaults.
    sqlx::raw_sql(
        "ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
        GRANT EXECUTE ON FUNCTION public.dn7_expire_audit() TO PUBLIC;
        CREATE FUNCTION public.unrelated() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::raw_sql(&include_str!("../deploy/runtime.sql").replace("dn7_runtime", &runtime))
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query("CREATE FUNCTION public.future_check() RETURNS int LANGUAGE sql AS 'SELECT 1'")
        .execute(&state.pool)
        .await
        .unwrap();
    let upgraded = !public_exec("dn7_expire_audit").await.unwrap()
        && !public_exec("future_check").await.unwrap();
    assert!(public_exec("unrelated").await.unwrap());
    assert!(
        init_protected && upgraded,
        "identity function grants, initial {init_protected}, upgraded {upgraded}"
    );
    let reduced = PgPool::connect(&login(&runtime, "pg-runtime"))
        .await
        .unwrap();
    let policy=sqlx::query_scalar::<_,bool>("SELECT has_table_privilege('audit','SELECT')
        AND has_table_privilege('clients','UPDATE') AND has_table_privilege('live_clients','SELECT')
        AND NOT has_any_column_privilege('live_clients','UPDATE')
        AND has_column_privilege('audit','action','INSERT') AND NOT has_table_privilege('audit','UPDATE,DELETE,TRUNCATE')
        AND NOT has_schema_privilege('public','CREATE') AND NOT has_table_privilege('_sqlx_migrations','UPDATE')
        AND NOT pg_has_role((SELECT relowner FROM pg_class WHERE oid='users'::regclass),'MEMBER')").fetch_one(&reduced).await.unwrap();
    assert!(policy);
    sqlx::query("INSERT INTO audit(action) VALUES('maintenance.test')")
        .execute(&reduced)
        .await
        .unwrap();
    sqlx::query("SELECT dn7_expire_audit()")
        .execute(&reduced)
        .await
        .unwrap();
    let mut runtime_cfg = Config::development(
        login(&runtime, "pg-runtime"),
        f.state.cfg.redis.clone(),
        ORIGIN.into(),
    )
    .unwrap();
    runtime_cfg.local = false;
    runtime_cfg.namespace = db.clone();
    let service_runtime = State::connect(runtime_cfg).await.unwrap();
    // Exercise the complete startup path and the system administrator's membership triggers
    // through the constrained role, with isolated credentials and no mail transport.
    let mut operator = Browser::new(app(service_runtime.clone()));
    let challenge = operator
        .post(
            "auth/setup",
            json!({"bootstrap":service_runtime.cfg.bootstrap}),
            200,
        )
        .await;
    let otp = totp_rs::TOTP::from_url(challenge["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    let mut data = registration("RuntimeDemo");
    data["ticket"] = challenge["ticket"].clone();
    data["otp"] = json!(otp);
    let registered = operator.post("auth/register", data, 200).await;
    assert_eq!(registered["user"]["id"], 10001);
    assert_eq!(
        operator.get("session", 200).await["user"]["system_admin"],
        true
    );
    operator.post("admin/verify",json!({"password":PASSWORD,"otp":totp_rs::TOTP::from_url(challenge["uri"].as_str().unwrap()).unwrap().generate(chrono::Utc::now().timestamp() as u64 + 30)}),200).await;
    modes::runtime_role_oidc(&mut operator).await;
    let constrained = Instance {
        database: db.clone(),
        root: f.root.clone(),
        state: service_runtime.clone(),
        router: app(service_runtime.clone()),
        setup: String::new(),
    };
    delegations::runtime(&constrained, &mut operator).await;
    drop(constrained);
    operator.post("auth/logout", json!({}), 200).await;
    dn7_id::jobs::clean(&service_runtime).await.unwrap();
    service_runtime.pool.close().await;
    reduced.close().await;
    state.pool.close().await;
    sqlx::query(&format!("DROP DATABASE {db}"))
        .execute(&f.root)
        .await
        .unwrap();
    for role in [&service, &runtime] {
        sqlx::query(&format!("DROP ROLE {role}"))
            .execute(&f.root)
            .await
            .unwrap();
    }
    for file in std::fs::read_dir(&private).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    std::fs::remove_dir(&private).unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn parallel_registration_and_independent_browser_sessions() {
    let f = Instance::start().await;
    let _ = f.system_admin().await;
    let mut desktop = f.browser();
    let mut two = f.browser();
    let mut three = f.browser();
    let mut four = f.browser();
    // Four distinct platforms exercise ID allocation independently of the
    // shared-environment step-up covered in protection::verify_action_and_quota.
    desktop.device = "Windows Chrome";
    two.device = "Mac Safari";
    three.device = "Linux Firefox";
    four.device = "Android Chrome Mobile";
    sqlx::query("UPDATE platform SET registrations=9998")
        .execute(&f.state.pool)
        .await
        .unwrap();
    let (a, b, c, d) = tokio::join!(
        desktop.post("auth/register", registration("Evergreen1"), 200),
        two.post("auth/register", registration("Evergreen2"), 200),
        three.post("auth/register", registration("Evergreen3"), 200),
        four.post("auth/register", registration("Evergreen4"), 200)
    );
    let ids = [a, b, c, d].map(|x| x["user"]["id"].as_i64().unwrap());
    assert_eq!(
        ids.iter().filter(|n| (10100..=99999).contains(*n)).count(),
        2
    );
    assert_eq!(
        ids.iter()
            .filter(|n| (100001..=9999999999).contains(*n))
            .count(),
        2
    );
    assert_eq!(
        ids.into_iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        4
    );
    let mut phone = f.browser();
    phone.device = "iPhone Mobile Safari";
    let mut tablet = f.browser();
    tablet.device = "iPad Safari";
    let login = json!({"login":"Evergreen1","password":PASSWORD});
    for b in [&mut phone, &mut tablet] {
        let next = b.post("auth/login", login.clone(), 200).await;
        assert_eq!(next["status"], "ok");
    }
    let devices = desktop.get("account/devices", 200).await;
    assert_eq!(devices["items"].as_array().unwrap().len(), 3);
    desktop.post("auth/logout", json!({}), 200).await;
    assert_eq!(phone.get("session", 200).await["user"]["id"], ids[0]);
    phone
        .post("account/exit", json!({"target":"others"}), 200)
        .await;
    let old = tablet.get("session", 200).await;
    assert_eq!(old["forced"], true);
    assert_eq!(
        phone.get("session", 200).await["user"]["device"],
        "phone_web"
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn system_admin_membership_requires_totp_and_retains_other_roles() {
    let f = Instance::start().await;
    let (mut admin, original) = f.enrolled_system_admin().await;
    let mut colleague = f.browser();
    let uid = colleague
        .post("auth/register", registration("OrchidDesk"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let other = roles::create(&mut admin, "运营组").await;
    admin_verification::unlock(&mut admin, &original).await;
    let admins = roles::administrator(&mut admin).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(1);
    let path = format!("admin/groups/{}", admins["id"].as_str().unwrap());
    admin
        .post(
            "admin/groups/member",
            json!({"id":other["id"],"user_id":10001,"expires_at":expiry}),
            200,
        )
        .await;
    let mut add = json!({"id":admins["id"],"user_id":uid,"reason":"批准加入","password":PASSWORD});
    let (incoming, _) = passkey_tests::enrol(&mut colleague).await;
    add["otp"] = json!(passkey_tests::fresh_otp(&f, 10001, &original).await);
    add["expires_at"] = json!(expiry);
    admin.post("admin/groups/member", add.clone(), 409).await;
    add["expires_at"] = Value::Null;
    add["otp"] = json!(passkey_tests::fresh_otp(&f, 10001, &original).await);
    admin.post("admin/groups/member", add, 200).await;
    assert!(colleague.get("session", 200).await["user"].is_null());
    assert_eq!(admin.get("session", 200).await["user"]["id"], 10001);
    let login = colleague
        .post(
            "auth/login",
            json!({"login":uid.to_string(),"password":PASSWORD}),
            200,
        )
        .await;
    colleague.post("auth/second",json!({"ticket":login["ticket"],"otp":passkey_tests::fresh_otp(&f,uid,&incoming).await}),200).await;
    let list = colleague.get(&path, 200).await;
    let members = list["items"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    for row in members {
        assert_eq!(row["locked"], false);
        assert!(row["expires_at"].is_null());
    }
    colleague.post("admin/groups/member",json!({"id":admins["id"],"user_id":10001,"remove":true,
        "reason":"调整职责","password":PASSWORD,"otp":passkey_tests::fresh_otp(&f,uid,&incoming).await}),200).await;
    assert_eq!(
        admin.get("session", 200).await["user"]["system_admin"],
        false
    );
    admin.get("admin/overview", 403).await;
    let list = colleague.get(&path, 200).await;
    assert_eq!(list["items"][0]["id"], uid);
    assert_eq!(list["items"][0]["locked"], true);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    colleague.post("admin/groups/member",json!({"id":admins["id"],"user_id":uid,"remove":true,
        "reason":"调整职责","password":PASSWORD,"otp":passkey_tests::fresh_otp(&f,uid,&incoming).await}),409).await;
    let extra = colleague
        .get(
            &format!("admin/groups/{}", other["id"].as_str().unwrap()),
            200,
        )
        .await;
    assert_eq!(extra["items"][0]["id"], 10001);
    let kept: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(extra["items"][0]["expires_at"].clone()).unwrap();
    assert_eq!(kept.timestamp_millis(), expiry.timestamp_millis());
    let reason:String=sqlx::query_scalar("SELECT detail->>'reason' FROM audit WHERE action='admin.membership' AND user_id=$1 LIMIT 1").bind(uid).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(reason, "调整职责");
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn operator_role_needs_totp_and_expires_on_time() {
    let f = Instance::start().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    let mut user = f.browser();
    let uid = user
        .post("auth/register", registration("TempAdmin"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let operator = admin.get("admin/groups", 200).await["items"][1]["id"].clone();
    let expiry = chrono::Utc::now() + chrono::Duration::days(1);
    let mut data = json!({"id":operator,"user_id":uid,"password":PASSWORD,"reason":"代班","expires_at":expiry});
    data["otp"] = json!(passkey_tests::fresh_otp(&f, 10001, &otp).await);
    admin.post("admin/groups/member", data.clone(), 409).await;
    let _ = passkey_tests::enrol(&mut user).await;
    data["otp"] = json!(passkey_tests::fresh_otp(&f, 10001, &otp).await);
    admin.post("admin/groups/member", data, 200).await;
    assert!(user.get("session", 200).await["user"].is_null());
    let status = || {
        sqlx::query_as::<_, (bool, bool, bool)>(
            "SELECT system_admin,dn7_protected(id),dn7_operator(id) FROM users WHERE id=$1",
        )
        .bind(uid)
        .fetch_one(&f.state.pool)
    };
    assert_eq!(status().await.unwrap(), (false, true, true));
    sqlx::query("UPDATE users SET totp=NULL WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap_err();
    sqlx::query("UPDATE memberships SET expires_at=now()-interval '1 second' WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(status().await.unwrap(), (false, false, false));
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn maintenance_recovery_requires_explicit_selection_if_multiple_system_admins() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    sqlx::query(
        "INSERT INTO users(id,username,nickname,password_hash,terms,privacy,system_admin,totp)
       VALUES(10555,'other','other','fixture','1','1',true,'fixture')",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    let folder = case_dir();
    assert!(
        local_run(&f, &folder, "init")
            .output()
            .unwrap()
            .status
            .success()
    );
    let run = || local_run(&f, &folder, "system-admin-recovery");
    assert!(
        !run()
            .env_remove("DN7_SYSTEM_ADMIN_ID")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !run()
            .env("DN7_SYSTEM_ADMIN_ID", "12345")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        run()
            .env("DN7_SYSTEM_ADMIN_ID", "10555")
            .output()
            .unwrap()
            .status
            .success()
    );
    let selected: Value =
        serde_json::from_slice(&std::fs::read(folder.join("recovery.json")).unwrap()).unwrap();
    assert_eq!(selected["id"], 10555);
    std::fs::remove_dir_all(&folder).unwrap();
    f.close().await;
}

async fn app_login(
    f: &Instance,
    admin: &mut Browser,
    person: &mut Browser,
    name: &str,
) -> (String, String) {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use sha2::{Digest, Sha256};
    let home = format!("https://{name}.example.org/");
    let callback = format!("{home}identity/callback");
    let app = admin
        .post(
            "admin/apps",
            json!({"app_type":"internal","service_key":name,"name":name,"policy":"open","enabled":true,
      "home":home,"callbacks":[callback],"logout_callbacks":[format!("{home}logged-out")]}),
            200,
        )
        .await;
    let client = app["id"].as_str().unwrap();
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{client}:{}", app["secret"].as_str().unwrap()))
    );
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = Uuid::new_v4().to_string();
    let form = [
        ("client_id", client),
        ("redirect_uri", callback.as_str()),
        ("response_type", "code"),
        ("scope", "openid profile profile.write"),
        ("state", &state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    let route = format!(
        "/oauth/authorize?{}",
        serde_urlencoded::to_string(form).unwrap()
    );
    let r = f
        .router
        .clone()
        .oneshot(Request::get(route).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let id = r.headers()["location"]
        .to_str()
        .unwrap()
        .split_once("request=")
        .unwrap()
        .1;
    let result = person.post("authorize", json!({"request":id}), 200).await;
    assert_eq!(result["status"], "redirect");
    let target = url::Url::parse(result["redirect"].as_str().unwrap()).unwrap();
    assert_eq!(
        target.host_str(),
        url::Url::parse(&home).unwrap().host_str()
    );
    assert!(
        target
            .query_pairs()
            .any(|(k, v)| k == "state" && v == state)
    );
    let code = target
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let result = protocol(
        &f.router,
        "/oauth/token",
        &auth,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &callback),
            ("code_verifier", &verifier),
        ],
        200,
    )
    .await;
    (auth, result["access_token"].as_str().unwrap().to_owned())
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn two_independent_applications_share_identity_and_browser_logout() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut desktop = f.browser();
    let mut mobile = f.browser();
    mobile.device = "Android Mobile";
    let uid = desktop
        .post("auth/register", registration("JadeWillow"), 200)
        .await["user"]["id"]
        .clone();
    mobile
        .post(
            "auth/login",
            json!({"login":"JadeWillow","password":PASSWORD}),
            200,
        )
        .await;
    let (a, ta) = app_login(&f, &mut admin, &mut desktop, "desk").await;
    let (b, tb) = app_login(&f, &mut admin, &mut desktop, "distribution").await;
    let check = |auth: &str, token: &str| {
        let auth = auth.to_owned();
        let token = token.to_owned();
        let router = f.router.clone();
        async move {
            protocol(
                &router,
                "/oauth/introspect",
                &auth,
                &[("token", &token)],
                200,
            )
            .await
        }
    };
    let left = check(&a, &ta).await;
    let right = check(&b, &tb).await;
    assert!(left["client_id"] != right["client_id"]);
    assert_eq!(check(&a, &tb).await, json!({"active":false}));
    assert_eq!(check(&b, &ta).await, json!({"active":false}));
    assert_eq!(left["sid"], right["sid"]);
    assert_eq!(left["sub"], uid.to_string());
    assert_eq!(left["sub"], right["sub"]);
    let action = |route: &str, payload: Value| {
        let req = Request::post(format!("/api/v1/app/{route}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {ta}"))
            .body(Body::from(payload.to_string()))
            .unwrap();
        f.router.clone().oneshot(req)
    };
    assert_eq!(
        action("profile", json!({"confirmed":true,"nickname":"青柳"}))
            .await
            .unwrap()
            .status(),
        200
    );
    let data = protocol(
        &f.router,
        "/oauth/userinfo",
        &format!("Bearer {tb}"),
        &[],
        200,
    )
    .await;
    assert_eq!(data["nickname"], "青柳");
    assert_eq!(data["mfa_enabled"], false);
    assert_eq!(data["email_verified"], false);
    assert!(data.get("email").is_none());
    assert_eq!(data["groups"], json!([]));
    assert_eq!(
        action("logout", json!({"confirmed":true}))
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(check(&a, &ta).await["active"], true);
    assert_eq!(check(&b, &tb).await["active"], true);
    assert_eq!(desktop.get("session", 200).await["user"]["id"], uid);
    let end = format!(
        "/logout?client_id={}&post_logout_redirect_uri=https%3A%2F%2Fdistribution.example.org%2Flogged-out&state=return42",
        right["client_id"].as_str().unwrap()
    );
    let r = f
        .router
        .clone()
        .oneshot(Request::get(end).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let ticket = r.headers()["location"]
        .to_str()
        .unwrap()
        .split_once("request=")
        .unwrap()
        .1;
    let ask = desktop
        .post("logout/confirm", json!({"request":ticket}), 200)
        .await;
    assert_eq!(ask["status"], "confirm");
    assert_eq!(check(&b, &tb).await["active"], true);
    let end = desktop
        .post(
            "logout/confirm",
            json!({"request":ticket,"confirmed":true,"current":ask["current"]}),
            200,
        )
        .await;
    assert_eq!(
        end["redirect"],
        "https://distribution.example.org/logged-out?state=return42"
    );
    assert_eq!(check(&a, &ta).await["active"], false);
    assert_eq!(check(&b, &tb).await["active"], false);
    assert!(desktop.get("session", 200).await["user"].is_null());
    assert_eq!(mobile.get("session", 200).await["user"]["id"], uid);
    let notices = protocol(&f.router, "/oauth/events", &b, &[], 200).await;
    let list = notices["items"].as_array().unwrap();
    assert!(list.iter().any(|v| v["type"] == "profile.updated"));
    assert!(
        list.iter()
            .any(|v| v["type"] == "session.revoked" && v["data"]["sid"] == right["sid"])
    );
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn password_and_preserved_name_boundaries() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut user = f.browser();
    for (length, expected) in [(5, 400), (129, 400), (6, 200)] {
        let mut r = registration("SilverLight");
        let value = "霞".repeat(length - 1) + "山";
        r["password"] = json!(value);
        r["confirm"] = json!(value);
        user.post("auth/register", r, expected).await;
    }
    let last = "霞".repeat(5) + "山";
    let next = "星".repeat(127) + "河";
    user.post(
        "account/password",
        json!({"password":last,"new_password":next,"confirm":next}),
        200,
    )
    .await;
    let logged = user
        .post(
            "auth/login",
            json!({"login":"SilverLight","password":next,"remember":true}),
            200,
        )
        .await;
    let uid = logged["user"]["id"].as_i64().unwrap();
    user.post(
        "account/username",
        json!({"username":"SouthernMoon","password":next}),
        200,
    )
    .await;
    user.post("auth/logout", json!({}), 200).await;
    assert_eq!(user.get("session", 200).await["hint"], "SouthernMoon");
    let mut other = f.browser();
    other
        .post("auth/register", registration("silverlight"), 409)
        .await;
    sqlx::query("UPDATE names SET expires_at=now()-interval '1 minute' WHERE user_id=$1 AND normalized='silverlight'").bind(uid).execute(&f.state.pool).await.unwrap();
    let result = other
        .post("auth/register", registration("silverlight"), 200)
        .await;
    assert!(result["user"]["id"] != uid);
    f.close().await;
}

mod passkey_tests {
    include!("support/stepup.rs");
    use super::*;
    use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

    // The test token signs real WebAuthn challenges. SoftPasskey has no resident
    // storage, so this adapter handles account selection and returns its handle.
    struct Device {
        token: WebauthnAuthenticator<SoftPasskey>,
        handle: Value,
        credential: Value,
        id: Value,
    }
    impl Device {
        async fn add(b: &mut Browser, label: &str, proof: Value) -> Self {
            let start = b.post("account/passkeys/start", proof, 200).await;
            let mut options = start["options"].clone();
            let selection = &mut options["publicKey"]["authenticatorSelection"];
            assert_eq!(selection["residentKey"], "required");
            assert_eq!(selection["requireResidentKey"], true);
            assert_eq!(selection["userVerification"], "required");
            selection["requireResidentKey"] = json!(false);
            let handle = options["publicKey"]["user"]["id"].clone();
            let mut token = WebauthnAuthenticator::new(SoftPasskey::new(true));
            let response = token
                .do_registration(
                    url::Url::parse(ORIGIN).unwrap(),
                    serde_json::from_value(options).unwrap(),
                )
                .unwrap();
            let credential = json!(response)["rawId"].clone();
            let added=b.post("account/passkeys/finish",
                json!({"ticket":start["ticket"],"credential":response,"label":label,"skip_second":true}),200).await;
            assert!(added["codes"].is_null());
            let list = b.get("account/passkeys", 200).await;
            let item = list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["label"] == label)
                .unwrap();
            assert_eq!(item["skip_second"], false);
            assert!(item["last_used_at"].is_null());
            Self {
                token,
                handle,
                credential,
                id: item["id"].clone(),
            }
        }
        async fn assertion(&mut self, b: &mut Browser) -> Value {
            self.assertion_with_uv(b, true).await
        }
        async fn assertion_with_uv(&mut self, b: &mut Browser, uv: bool) -> Value {
            let mut proof = b
                .post("auth/verify/start", json!({"action":"login"}), 200)
                .await;
            if proof["stage"] == "click" {
                proof = b
                    .post(
                        "auth/verify/solve",
                        json!({"action":"login","ticket":proof["ticket"]}),
                        200,
                    )
                    .await;
            }
            assert_eq!(proof["stage"], "passed");
            let start = b
                .post(
                    "auth/passkey/start",
                    json!({"human_ticket":proof["ticket"],"remember":false}),
                    200,
                )
                .await;
            let assertion = self.sign(start["options"].clone(), uv);
            json!({"ticket":start["ticket"],"credential":assertion,"skip_second":true,"id":10001})
        }
        fn sign(&mut self, mut options: Value, uv: bool) -> Value {
            assert!(options["mediation"].is_null());
            assert_eq!(options["publicKey"]["userVerification"], "required");
            assert_eq!(options["publicKey"]["allowCredentials"], json!([]));
            if !uv {
                options["publicKey"]["userVerification"] = json!("discouraged");
            }
            options["publicKey"]["allowCredentials"] =
                json!([{"id":self.credential,"type":"public-key"}]);
            let mut assertion = json!(
                self.token
                    .do_authentication(
                        url::Url::parse(ORIGIN).unwrap(),
                        serde_json::from_value(options).unwrap()
                    )
                    .unwrap()
            );
            assertion["response"]["userHandle"] = self.handle.clone();
            assertion
        }
        async fn login(&mut self, b: &mut Browser) -> Value {
            let assertion = self.assertion(b).await;
            b.post("auth/passkey/finish", assertion, 200).await
        }
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn conditional_login_reuses_the_browser_check_without_reserving_a_login() {
        let f = Instance::start().await;
        let _system = f.system_admin().await;
        let mut person = f.browser();
        let account = person
            .post("auth/register", registration("KeyFormDemo"), 200)
            .await;
        let mut key = Device::add(&mut person, "同步密钥", json!({"password":PASSWORD})).await;
        let mut browser = f.browser();
        let request = json!({"action":"login","conditional":true});
        let check = browser
            .post("auth/verify/start", request.clone(), 200)
            .await;
        assert_eq!(check["stage"], "passed");
        let options = &check["passkey"];
        assert_eq!(options["publicKey"]["userVerification"], "required");
        assert_eq!(options["publicKey"]["timeout"], 180000);
        assert!(options["state"].is_null());
        assert!(options["generation"].is_null());
        let credential = key.sign(options.clone(), true);
        let result = browser
            .post(
                "auth/passkey/finish",
                json!({
                    "human_ticket": check["ticket"],"credential":credential,"remember":true
                }),
                200,
            )
            .await;
        assert_eq!(result["user"]["id"], account["user"]["id"]);
        assert_eq!(result["user"]["remembered"], true);
        assert!(!browser.cookies["dn7_hint"].is_empty());

        let mut regular = f.browser();
        let challenge = regular
            .post("auth/verify/start", request.clone(), 200)
            .await;
        regular.post("auth/login",json!({"login":"KeyFormDemo","password":PASSWORD,"human_ticket":challenge["ticket"]}),200).await;
        let mut manual = f.browser();
        let challenge = manual.post("auth/verify/start", request.clone(), 200).await;
        let ceremony = manual
            .post(
                "auth/passkey/start",
                json!({"human_ticket":challenge["ticket"]}),
                200,
            )
            .await;
        assert_ne!(
            ceremony["options"]["publicKey"]["challenge"],
            challenge["passkey"]["publicKey"]["challenge"]
        );
        let credential = key.sign(ceremony["options"].clone(), true);
        manual
            .post(
                "auth/passkey/finish",
                json!({"ticket":ceremony["ticket"],"credential":credential}),
                200,
            )
            .await;

        let mut second = f.browser();
        enrol(&mut person).await;
        let check = second.post("auth/verify/start", request, 200).await;
        let credential = key.sign(check["passkey"].clone(), true);
        let second_step = second
            .post(
                "auth/passkey/finish",
                json!({"human_ticket":check["ticket"],"credential":credential}),
                200,
            )
            .await;
        assert_eq!(second_step["status"], "second");
        let mut other = f.browser();
        let normal = other
            .post("auth/verify/start", json!({"action":"login"}), 200)
            .await;
        assert!(normal.get("passkey").is_none());
        let forgot = other
            .post(
                "auth/verify/start",
                json!({"action":"forgot","conditional":true}),
                200,
            )
            .await;
        assert!(forgot.get("passkey").is_none());
        f.close().await;
    }

    pub(super) async fn fresh_otp(f: &Instance, id: i64, otp: &totp_rs::TOTP) -> String {
        sqlx::query("UPDATE users SET totp_counter=-1 WHERE id=$1")
            .bind(id)
            .execute(&f.state.pool)
            .await
            .unwrap();
        otp.generate_current().unwrap()
    }

    pub(super) async fn enrol(person: &mut Browser) -> (totp_rs::TOTP, Value) {
        let seed = person
            .post("account/totp/start", json!({"password":PASSWORD}), 200)
            .await;
        let otp = totp_rs::TOTP::from_url(seed["uri"].as_str().unwrap()).unwrap();
        let backup = person
            .post(
                "account/totp/finish",
                json!({"ticket":seed["ticket"],"otp":otp.generate_current().unwrap()}),
                200,
            )
            .await;
        (otp, backup["codes"].clone())
    }

    async fn enable(
        f: &Instance,
        person: &mut Browser,
        id: i64,
        device: &Device,
        otp: &totp_rs::TOTP,
    ) {
        person
            .post(
                "account/passkeys/update",
                json!({"password":PASSWORD,"id":device.id,
            "skip_second":true,"otp":fresh_otp(f,id,otp).await}),
                200,
            )
            .await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_user_verification_expiry_and_unusual_login_without_a_second_factor() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let f = Instance::start().await;
        let _admin = f.system_admin().await;
        let mut person = f.browser();
        let user = person
            .post("auth/register", registration("BrowserKey"), 200)
            .await;
        let uid = user["user"]["id"].as_i64().unwrap();
        let mut device = Device::add(&mut person, "测试", json!({"password":PASSWORD})).await;
        let mut b = f.browser();
        let no_uv = device.assertion_with_uv(&mut b, false).await;
        assert_eq!(
            b.post("auth/passkey/finish", no_uv, 401).await["reason"],
            "passkey_failed"
        );
        let mut damaged = device.assertion(&mut b).await;
        damaged["credential"]["response"]["signature"] = json!("AAAAAAAA");
        b.post("auth/passkey/finish", damaged, 401).await;
        let timed_out = device.assertion(&mut b).await;
        let ticket = timed_out["ticket"].as_str().unwrap();
        let mut redis = redis::Client::open(f.state.cfg.redis.as_str())
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let key = format!(
            "{}:passkey-login:{}",
            f.database,
            URL_SAFE_NO_PAD.encode(Sha256::digest(ticket))
        );
        let lifetime: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut redis)
            .await
            .unwrap();
        assert!((1..=180).contains(&lifetime));
        redis::cmd("EXPIRE")
            .arg(&key)
            .arg(0)
            .query_async::<()>(&mut redis)
            .await
            .unwrap();
        assert_eq!(
            b.post("auth/passkey/finish", timed_out, 400).await["reason"],
            "verification_expired"
        );
        sqlx::query(
            "INSERT INTO audit(action,user_id) SELECT 'login.failed',$1 FROM generate_series(1,3)",
        )
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
        let verified = device.login(&mut b).await;
        assert_eq!(verified["user"]["id"], uid);
        assert_eq!(b.get("session", 200).await["user"]["id"], uid);
        assert_eq!(
            b.post("account/verify/start", json!({"action":"totp"}), 200)
                .await["required"],
            true
        );
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_second_step_consumes_only_the_winning_recovery_code() {
        let f = Instance::start().await;
        let _system_admin = f.system_admin().await;
        let mut person = f.browser();
        person
            .post("auth/register", registration("SnowyMorning"), 200)
            .await;
        let mut device = Device::add(&mut person, "电脑", json!({"password":PASSWORD})).await;
        let (_, codes) = enrol(&mut person).await;
        let mut a = f.browser();
        let mut b = f.browser();
        let challenge = device.login(&mut a).await;
        assert_eq!(challenge["status"], "second");
        let ticket = &challenge["ticket"];
        b.post(
            "auth/second",
            json!({"ticket":ticket,"recovery_code":codes[0]}),
            403,
        )
        .await;
        let wrong = a
            .post(
                "auth/second",
                json!({"ticket":ticket,"recovery_code":"wrong"}),
                401,
            )
            .await;
        assert_eq!(wrong["reason"], "recovery_incorrect");
        b.cookies = a.cookies.clone();
        let path = "/api/v1/auth/second";
        let (first, second) = tokio::join!(
            a.request(
                "POST",
                path,
                json!({"ticket":ticket,"recovery_code":codes[0]})
            ),
            b.request(
                "POST",
                path,
                json!({"ticket":ticket,"recovery_code":codes[1]})
            )
        );
        let mut statuses = [first.0.as_u16(), second.0.as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 400]);
        assert_eq!(person.get("account/codes", 200).await["remaining"], 9);
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_second_step_stops_at_the_attempt_limit() {
        let f = Instance::start().await;
        let _system_admin = f.system_admin().await;
        let mut person = f.browser();
        person
            .post("auth/register", registration("CherryDay"), 200)
            .await;
        let mut device = Device::add(&mut person, "电脑", json!({"password":PASSWORD})).await;
        let (_, codes) = enrol(&mut person).await;
        let mut locked = f.browser();
        let step = device.login(&mut locked).await;
        for _ in 0..7 {
            locked
                .post(
                    "auth/second",
                    json!({"ticket":step["ticket"],"otp":"wrong"}),
                    401,
                )
                .await;
        }
        let limit = locked
            .post(
                "auth/second",
                json!({"ticket":step["ticket"],"otp":"wrong"}),
                429,
            )
            .await;
        assert_eq!(limit["reason"], "login_limit");
        locked
            .post(
                "auth/second",
                json!({"ticket":step["ticket"],"recovery_code":codes[0]}),
                400,
            )
            .await;
        assert_eq!(person.get("account/codes", 200).await["remaining"], 10);
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_capacity_and_permanent_deletion() {
        let f = Instance::start().await;
        let _system_admin = f.system_admin().await;
        let mut person = f.browser();
        let u = person
            .post("auth/register", registration("ForestTen"), 200)
            .await;
        let id = u["user"]["id"].as_i64().unwrap();
        let mut first = Device::add(&mut person, "原始设备", json!({"password":PASSWORD})).await;
        let next = person
            .post("account/passkeys/start", json!({"password":PASSWORD}), 200)
            .await;
        assert_eq!(
            next["options"]["publicKey"]["excludeCredentials"][0]["id"],
            first.credential
        );
        for i in 2..=10 {
            Device::add(
                &mut person,
                &format!("设备 {i}"),
                json!({"password":PASSWORD}),
            )
            .await;
        }
        person
            .post("account/passkeys/start", json!({"password":PASSWORD}), 400)
            .await;
        assert_eq!(person.get("session", 200).await["user"]["passkeys"], 10);
        let deletion = json!({"password":PASSWORD,"confirm":true});
        person.post("account/delete", deletion.clone(), 200).await;
        let pending = first.login(&mut person).await;
        assert_eq!(pending["status"], "restore");
        person
            .post("auth/restore", json!({"ticket":pending["ticket"]}), 200)
            .await;
        assert_eq!(
            person.get("account/passkeys", 200).await["items"][0]["current"],
            true
        );
        person.post("account/delete", deletion, 200).await;
        sqlx::query("UPDATE users SET deleting_at=now()-interval '16 days' WHERE id=$1")
            .bind(id)
            .execute(&f.state.pool)
            .await
            .unwrap();
        dn7_id::jobs::clean(&f.state).await.unwrap();
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id=$1")
            .bind(id)
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
        assert_eq!(remaining, 0);
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_admin_grant_requires_totp_and_blocks_legacy_exemptions() {
        let f = Instance::start().await;
        let (mut system_admin, original) = f.enrolled_system_admin().await;
        let mut first = Device::add(
            &mut system_admin,
            "系统管理员",
            json!({"password":PASSWORD,"otp":fresh_otp(&f,10001,&original).await}),
        )
        .await;
        system_admin
            .post(
                "account/passkeys/update",
                json!({"id":first.id,"skip_second":true,"password":PASSWORD,
                    "otp":fresh_otp(&f,10001,&original).await}),
                409,
            )
            .await;
        // A key saved by an older release must still require the second step.
        sqlx::query("UPDATE passkeys SET skip_second=true WHERE user_id=10001")
            .execute(&f.state.pool)
            .await
            .unwrap();
        assert_eq!(first.login(&mut f.browser()).await["status"], "second");
        assert_eq!(
            system_admin.get("account/passkeys", 200).await["items"][0]["skip_second"],
            false
        );
        system_admin
            .post(
                "account/factors/remove",
                json!({"id":"totp","password":PASSWORD,"otp":fresh_otp(&f,10001,&original).await}),
                409,
            )
            .await;
        let group = roles::administrator(&mut system_admin).await;
        let mut successor = f.browser();
        let user = successor
            .post("auth/register", registration("SeasideSun"), 200)
            .await;
        let uid = user["user"]["id"].as_i64().unwrap();
        let mut second = Device::add(&mut successor, "接任人", json!({"password":PASSWORD})).await;
        system_admin
            .post(
                "admin/groups/member",
                json!({"id":group["id"],"user_id":uid,"reason":"添加管理员",
            "password":PASSWORD,"otp":fresh_otp(&f,10001,&original).await}),
                409,
            )
            .await;
        let (incoming, _) = enrol(&mut successor).await;
        enable(&f, &mut successor, uid, &second, &incoming).await;
        system_admin
            .post(
                "admin/groups/member",
                json!({"id":group["id"],"user_id":uid,"reason":"添加管理员",
            "password":PASSWORD,"otp":fresh_otp(&f,10001,&original).await}),
                200,
            )
            .await;
        assert_eq!(first.login(&mut f.browser()).await["status"], "second");
        assert_eq!(second.login(&mut successor).await["status"], "second");
        let reset: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE NOT skip_second")
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
        assert_eq!(reset, 1);
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn operator_passkeys_require_second_factor_even_with_a_legacy_exemption() {
        let f = Instance::start().await;
        let _admin = f.system_admin().await;
        let mut user = f.browser();
        let id = user
            .post("auth/register", registration("OperatorKeys"), 200)
            .await["user"]["id"]
            .as_i64()
            .unwrap();
        let mut key = Device::add(&mut user, "operator", json!({"password":PASSWORD})).await;
        let (otp, _) = enrol(&mut user).await;
        enable(&f, &mut user, id, &key, &otp).await;
        let mut old = f.browser();
        assert_eq!(key.login(&mut old).await["status"], "ok");
        sqlx::query("INSERT INTO memberships(role_id,user_id) SELECT id,$1 FROM roles WHERE builtin AND name='DN7-ID 管理员'")
            .bind(id).execute(&f.state.pool).await.unwrap();
        assert!(old.get("session", 200).await["user"].is_null());
        assert_eq!(key.login(&mut f.browser()).await["status"], "second");
        assert_eq!(
            user.get("account/passkeys", 200).await["items"][0]["skip_second"],
            false
        );
        user.post(
            "account/verify/start",
            json!({"action":"passkey_enable","target":key.id}),
            409,
        )
        .await;
        user.post(
            "account/passkeys/update",
            json!({"id":key.id,"skip_second":true,
            "password":PASSWORD,"otp":fresh_otp(&f,id,&otp).await}),
            409,
        )
        .await;
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_survives_password_change_and_totp_removal_without_future_exemption() {
        let f = Instance::start().await;
        let _system_admin = f.system_admin().await;
        let mut person = f.browser();
        let user = person
            .post("auth/register", registration("SoundTree"), 200)
            .await;
        let id = user["user"]["id"].as_i64().unwrap();
        let mut device = Device::add(&mut person, "手表", json!({"password":PASSWORD})).await;
        let (generator, _) = enrol(&mut person).await;
        enable(&f, &mut person, id, &device, &generator).await;
        let mut quick = f.browser();
        assert_eq!(device.login(&mut quick).await["status"], "ok");
        let removed = quick
            .post(
                "account/factors/remove",
                json!({"id":"totp","password":PASSWORD,
            "otp":fresh_otp(&f,id,&generator).await}),
                200,
            )
            .await;
        assert_eq!(removed["signed_out"], true);
        assert_eq!(quick.get("session", 200).await["forced"], true);
        assert_eq!(
            person.get("account/passkeys", 200).await["items"][0]["skip_second"],
            false
        );
        assert_eq!(person.get("account/codes", 200).await["remaining"], 0);
        let (new_otp, _) = enrol(&mut person).await;
        assert_eq!(device.login(&mut quick).await["status"], "second");
        enable(&f, &mut person, id, &device, &new_otp).await;
        let pw = "Another autumn day 461";
        person
            .post(
                "account/password",
                json!({"password":PASSWORD,"new_password":pw,"confirm":pw,
            "otp":fresh_otp(&f,id,&new_otp).await}),
                200,
            )
            .await;
        assert_eq!(device.login(&mut person).await["status"], "second");
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_login_requires_an_unused_browser_challenge_and_matching_handle() {
        let f = Instance::start().await;
        let mut system_admin = f.system_admin().await;
        let mut account = f.browser();
        let u = account
            .post("auth/register", registration("SkyKeyUser"), 200)
            .await;
        let id = &u["user"]["id"];
        let mut device = Device::add(&mut account, "电脑", json!({"password":PASSWORD})).await;
        assert_eq!(account.get("session", 200).await["user"]["passkeys"], 1);
        assert_eq!(account.get("account/codes", 200).await["enabled"], false);
        assert_eq!(
            system_admin.get(&format!("admin/users/{id}"), 200).await["user"]["mfa"],
            false
        );
        account
            .post(
                "account/passkeys/update",
                json!({"id":device.id,"password":PASSWORD,"skip_second":true}),
                409,
            )
            .await;
        account
            .post(
                "account/passkeys/update",
                json!({"id":device.id,"password":PASSWORD,"label":"家用电脑"}),
                200,
            )
            .await;
        let mut password = f.browser();
        let login = password
            .post(
                "auth/login",
                json!({"login":"SkyKeyUser","password":PASSWORD}),
                200,
            )
            .await;
        assert_eq!(login["status"], "ok");
        let mut b = f.browser();
        let mut invalid = device.assertion(&mut b).await;
        invalid["credential"]["response"]["userHandle"] = json!("AAAAAAAAAAAAAAAAAAAAAA");
        b.post("auth/passkey/finish", invalid, 401).await;
        let foreign = device.assertion(&mut b).await;
        f.browser().post("auth/passkey/finish", foreign, 403).await;
        let assertion = device.assertion(&mut b).await;
        let session = b.post("auth/passkey/finish", assertion.clone(), 200).await;
        assert_eq!(&session["user"]["id"], id);
        assert_eq!(session["user"]["remembered"], true);
        assert!(b.cookies["dn7_hint"].is_empty());
        let long_lived:bool=sqlx::query_scalar("SELECT remembered AND expires_at-created_at=interval '30 days' FROM sessions WHERE ref=$1")
            .bind(Uuid::parse_str(session["user"]["current"].as_str().unwrap()).unwrap()).fetch_one(&f.state.pool).await.unwrap();
        assert!(long_lived);
        let list = b.get("account/passkeys", 200).await;
        let item = &list["items"][0];
        assert_eq!(item["label"], "家用电脑");
        assert_eq!(item["current"], true);
        assert_eq!(item["current_skipped"], false);
        assert!(item["last_used_at"].is_string());
        let mut same_browser = f.browser();
        same_browser.cookies = b.cookies.clone();
        same_browser.cookies.remove("dn7_session");
        same_browser
            .post("auth/passkey/finish", assertion, 400)
            .await;
        let (client, access) = app_login(&f, &mut system_admin, &mut b, "keydesk").await;
        let info = protocol(
            &f.router,
            "/oauth/userinfo",
            &format!("Bearer {access}"),
            &[],
            200,
        )
        .await;
        assert_eq!(info["mfa_enabled"], false);
        let removed = b
            .post(
                "account/passkeys/remove",
                json!({"password":PASSWORD,"id":device.id}),
                200,
            )
            .await;
        assert_eq!(removed["signed_out"], true);
        assert_eq!(b.get("session", 200).await["forced"], true);
        let revoked = protocol(
            &f.router,
            "/oauth/introspect",
            &client,
            &[("token", &access)],
            200,
        )
        .await;
        assert_eq!(revoked, json!({"active":false}));
        let notices = protocol(&f.router, "/oauth/events", &client, &[], 200).await;
        assert!(
            notices["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["type"] == "session.revoked")
        );
        assert_eq!(&password.get("session", 200).await["user"]["id"], id);
        assert_eq!(account.get("session", 200).await["user"]["passkeys"], 0);
        let revoked = device.assertion(&mut b).await;
        b.post("auth/passkey/finish", revoked, 401).await;
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_exemption_is_per_credential_and_revokes_only_skipped_sessions() {
        let f = Instance::start().await;
        let mut admin = f.system_admin().await;
        let mut person = f.browser();
        let user = person
            .post("auth/register", registration("TwoPasskeys"), 200)
            .await;
        let id = user["user"]["id"].as_i64().unwrap();
        let mut a = Device::add(&mut person, "平板", json!({"password":PASSWORD})).await;
        let mut b = Device::add(&mut person, "手机", json!({"password":PASSWORD})).await;
        let seed = person
            .post("account/totp/start", json!({"password":PASSWORD}), 200)
            .await;
        let generator = totp_rs::TOTP::from_url(seed["uri"].as_str().unwrap()).unwrap();
        person
            .post(
                "account/totp/finish",
                json!({"ticket":seed["ticket"],"otp":"wrong"}),
                401,
            )
            .await;
        let backup = person
            .post(
                "account/totp/finish",
                json!({"ticket":seed["ticket"],"otp":generator.generate_current().unwrap()}),
                200,
            )
            .await;
        let codes = backup["codes"].as_array().unwrap();
        assert_eq!(codes.len(), 10);
        sqlx::query("UPDATE users SET email='two@example.invalid' WHERE id=$1")
            .bind(id)
            .execute(&f.state.pool)
            .await
            .unwrap();
        let mut checked = f.browser();
        let step = a.login(&mut checked).await;
        assert_eq!(step["status"], "second");
        assert!(checked.get("session", 200).await["user"].is_null());
        checked
            .post(
                "auth/second",
                json!({"ticket":step["ticket"],"otp":"wrong"}),
                401,
            )
            .await;
        checked
            .post(
                "auth/second",
                json!({"ticket":step["ticket"],"recovery_code":codes[0]}),
                200,
            )
            .await;
        assert_eq!(
            checked.get("session", 200).await["user"]["remembered"],
            true
        );
        assert!(checked.cookies["dn7_hint"].is_empty());
        let mut pending = f.browser();
        let stale = a.login(&mut pending).await;
        let mut stale_start = f.browser();
        let assertion = a.assertion(&mut stale_start).await;
        person
            .post(
                "account/passkeys/update",
                json!({"id":a.id,"password":PASSWORD,"skip_second":true,"recovery_code":codes[1]}),
                401,
            )
            .await;
        person
            .post(
                "account/passkeys/update",
                json!({"id":a.id,"password":PASSWORD,"skip_second":true,
            "otp":fresh_otp(&f,id,&generator).await}),
                200,
            )
            .await;
        pending
            .post(
                "auth/second",
                json!({"ticket":stale["ticket"],"recovery_code":codes[1]}),
                400,
            )
            .await;
        stale_start
            .post("auth/passkey/finish", assertion, 401)
            .await;
        let mut bypass = f.browser();
        assert_eq!(a.login(&mut bypass).await["status"], "ok");
        assert_eq!(
            bypass.get("account/passkeys", 200).await["items"][0]["current_skipped"],
            true
        );
        assert_eq!(b.login(&mut pending).await["status"], "second");
        let mut password = f.browser();
        let step = password
            .post(
                "auth/login",
                json!({"login":"TwoPasskeys","password":PASSWORD}),
                200,
            )
            .await;
        assert_eq!(step["status"], "second");
        password
            .post(
                "auth/second",
                json!({"ticket":step["ticket"],"otp":"wrong"}),
                401,
            )
            .await;
        password
            .post(
                "auth/second",
                json!({"ticket":step["ticket"],"otp":fresh_otp(&f,id,&generator).await}),
                200,
            )
            .await;
        sqlx::query(
            "INSERT INTO audit(action,user_id) SELECT 'login.failed',$1 FROM generate_series(1,3)",
        )
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
        let mut suspicious = f.browser();
        let risk = a.login(&mut suspicious).await;
        assert_eq!(risk["status"], "second");
        suspicious
            .post(
                "auth/second",
                json!({"ticket":risk["ticket"],"recovery_code":codes[1]}),
                200,
            )
            .await;
        let off = bypass
            .post(
                "account/passkeys/update",
                json!({"id":a.id,"password":PASSWORD,"skip_second":false,
            "otp":fresh_otp(&f,id,&generator).await}),
                200,
            )
            .await;
        assert_eq!(off["signed_out"], true);
        assert_eq!(bypass.get("session", 200).await["forced"], true);
        assert_eq!(checked.get("session", 200).await["user"]["id"], id);
        assert_eq!(suspicious.get("session", 200).await["user"]["id"], id);
        person
            .post(
                "account/passkeys/remove",
                json!({"id":a.id,"password":PASSWORD,
            "otp":fresh_otp(&f,id,&generator).await}),
                200,
            )
            .await;
        assert_eq!(checked.get("session", 200).await["forced"], true);
        assert_eq!(suspicious.get("session", 200).await["forced"], true);
        assert_eq!(password.get("session", 200).await["user"]["id"], id);
        let events:i64=sqlx::query_scalar("SELECT count(*) FROM outbox WHERE user_id=$1 AND kind='notice' AND payload LIKE 'security.passkey_%'")
            .bind(id).fetch_one(&f.state.pool).await.unwrap();
        assert_eq!(events, 3);
        person
            .post(
                "account/exit",
                json!({"target":"compromised","confirm":true,"password":PASSWORD,"otp":fresh_otp(&f,id,&generator).await}),
                200,
            )
            .await;
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id=$1")
            .bind(id)
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(admin.get("session", 200).await["user"]["id"], 10001);
        f.close().await;
    }

    #[tokio::test]
    #[ignore = "requires isolated local PostgreSQL and Redis"]
    async fn passkey_migration_refuses_legacy_credentials_or_a_system_admin_without_totp() {
        let f = Instance::start().await;
        let mut tx = f.state.pool.begin().await.unwrap();
        sqlx::raw_sql("CREATE SCHEMA old_keys; SET LOCAL search_path TO old_keys;")
            .execute(&mut *tx)
            .await
            .unwrap();
        let migrations = sqlx::migrate!("./migrations");
        for m in migrations.iter().filter(|m| m.version <= 12) {
            sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
        }
        sqlx::raw_sql("INSERT INTO users(id,username,nickname,password_hash,terms,privacy,owner)
                VALUES(10001,'Previous','Previous','fixture','1','1',true);
                INSERT INTO security_keys(credential,user_id,label,data) VALUES('legacy',10001,'fixture','{}');")
            .execute(&mut *tx).await.unwrap();
        let migration = migrations.iter().find(|m| m.version == 13).unwrap();
        for reason in ["security_keys", "totp"] {
            sqlx::query("SAVEPOINT upgrade")
                .execute(&mut *tx)
                .await
                .unwrap();
            let e = sqlx::raw_sql(&migration.sql)
                .execute(&mut *tx)
                .await
                .unwrap_err();
            assert!(e.to_string().contains(reason), "{e}");
            sqlx::query("ROLLBACK TO SAVEPOINT upgrade")
                .execute(&mut *tx)
                .await
                .unwrap();
            if reason == "security_keys" {
                let count: i64 = sqlx::query_scalar("SELECT count(*) FROM security_keys")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                assert_eq!(count, 1);
                sqlx::query("DELETE FROM security_keys")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
        }
        sqlx::query("UPDATE users SET totp='fixture' WHERE owner")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(&migration.sql)
            .execute(&mut *tx)
            .await
            .unwrap();
        let kept:bool=sqlx::query_scalar("SELECT to_regclass('security_keys') IS NULL AND to_regclass('passkeys') IS NOT NULL AND EXISTS (SELECT FROM users WHERE owner AND id=10001)")
            .fetch_one(&mut *tx).await.unwrap();
        assert!(kept);
        tx.rollback().await.unwrap();
        f.close().await;
    }
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn confirmed_security_incident_ends_every_device_and_records_a_notice() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut desktop = f.browser();
    let mut mobile = f.browser();
    mobile.device = "iPhone Mobile Safari";
    let user = desktop
        .post("auth/register", registration("CloudGrove"), 200)
        .await;
    let uid = user["user"]["id"].as_i64().unwrap();
    mobile
        .post(
            "auth/login",
            json!({"login":"CloudGrove","password":PASSWORD}),
            200,
        )
        .await;
    sqlx::query("UPDATE users SET email='cloudgrove@example.invalid' WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    desktop
        .post("account/exit", json!({"target":"compromised"}), 400)
        .await;
    desktop
        .post(
            "account/exit",
            json!({"target":"compromised","confirm":true}),
            400,
        )
        .await;
    let unrelated = desktop
        .post(
            "account/verify/finish",
            json!({"action":"password","method":"password","password":PASSWORD}),
            200,
        )
        .await;
    desktop
        .post(
            "account/exit",
            json!({"target":"compromised","confirm":true,"verification":unrelated["verification"]}),
            400,
        )
        .await;
    let check = desktop
        .post("account/verify/start", json!({"action":"compromised"}), 200)
        .await;
    assert_eq!(check["required"], true);
    let proof = desktop
        .post(
            "account/verify/finish",
            json!({"action":"compromised","method":"password","password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(
        desktop.get("account/devices", 200).await["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    desktop
        .post(
            "account/exit",
            json!({"target":"compromised","confirm":true,"verification":proof["verification"]}),
            200,
        )
        .await;
    for browser in [&mut desktop, &mut mobile] {
        let result = browser.get("session", 200).await;
        assert!(result["user"].is_null());
        assert_eq!(result["forced"], true);
    }
    let notice=sqlx::query_scalar::<_,i64>("SELECT count(*) FROM audit a JOIN outbox o ON a.user_id=o.user_id AND a.at=o.created_at WHERE a.user_id=$1 AND a.action='security.compromised' AND o.kind='notice' AND o.payload=a.action").bind(uid).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(notice, 1);
    assert_eq!(admin.get("session", 200).await["user"]["id"], 10001);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn device_lists_only_count_live_online_records() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut user = f.browser();
    let account = user
        .post("auth/register", registration("SignalLine"), 200)
        .await;
    let uid = account["user"]["id"].as_i64().unwrap();
    // An unexpired database row without a matching Redis record is offline.
    sqlx::query("INSERT INTO sessions(sid,user_id,device,remembered,ip,os,browser,expires_at) VALUES(gen_random_uuid()::text,$1,'phone_web',false,'local','iOS','Safari',now()+interval '2 hours')").bind(uid).execute(&f.state.pool).await.unwrap();
    let devices = user.get("account/devices", 200).await;
    assert_eq!(devices["items"].as_array().unwrap().len(), 1);
    assert_eq!(devices["items"][0]["current"], true);
    assert!(devices["items"][0].get("sid").is_none());
    let person = admin.get(&format!("admin/users/{uid}"), 200).await;
    let rows = person["user"]["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get("ip").is_none() && rows[0].get("sid").is_none());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn application_key_rotation_preserves_the_session_and_only_activity_counts() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut person = f.browser();
    let mut signup = registration("BrookSide");
    signup["remember"] = json!(false);
    let result = person.post("auth/register", signup, 200).await;
    let uid = result["user"]["id"].as_i64().unwrap();
    let (first, token) = app_login(&f, &mut admin, &mut person, "notebook").await;
    let check = "/oauth/introspect";
    let request = [("token", token.as_str())];
    let data = protocol(&f.router, check, &first, &request, 200).await;
    let client = data["client_id"].as_str().unwrap();
    let next = admin
        .post(
            "admin/apps/change",
            json!({"id":client,"action":"rotate"}),
            200,
        )
        .await;
    let second = format!(
        "Basic {}",
        STANDARD.encode(format!("{client}:{}", next["secret"].as_str().unwrap()))
    );
    for credentials in [&first, &second] {
        let fresh = protocol(&f.router, check, credentials, &request, 200).await;
        assert_eq!(fresh, data);
    }
    admin
        .post(
            "admin/apps/change",
            json!({"id":client,"action":"revoke"}),
            200,
        )
        .await;
    assert_eq!(
        protocol(&f.router, check, &first, &request, 401).await["error"],
        "invalid_client"
    );
    let (before,end)=sqlx::query_as::<_,(chrono::DateTime<chrono::Utc>,chrono::DateTime<chrono::Utc>)>("UPDATE sessions SET last_seen=now()-interval '10 minutes' WHERE user_id=$1 RETURNING last_seen,expires_at").bind(uid).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(
        protocol(&f.router, check, &second, &request, 200).await,
        data
    );
    let seen = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
        "SELECT last_seen FROM sessions WHERE user_id=$1",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(seen, before);
    assert_eq!(
        protocol(
            &f.router,
            check,
            &second,
            &[("token", &token), ("activity", "true")],
            200
        )
        .await,
        data
    );
    let (active, unchanged) = sqlx::query_as::<
        _,
        (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    >("SELECT last_seen,expires_at FROM sessions WHERE user_id=$1")
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert!(active > seen);
    assert_eq!(end, unchanged);
    sqlx::query("UPDATE sessions SET last_seen=now()-interval '31 minutes' WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(
        protocol(&f.router, check, &second, &request, 200).await,
        json!({"active":false})
    );
    assert_eq!(person.get("session", 200).await["forced"], false);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_signup_returns_an_authorization_code_without_exposing_identity() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut person = f.browser();
    let group = admin
        .post("admin/groups", json!({"name":"发布人"}), 200)
        .await;
    let callback = "https://portal.example.org/return";
    let mut config = json!({"app_type":"internal","service_key":"publishing","name":"发布平台","policy":"any","groups":[group["id"]],"enabled":true,
        "home":"https://portal.example.org/","callbacks":[callback],"accent":"violet"});
    let client = admin.post("admin/apps", config.clone(), 200).await;
    let request = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", client["id"].as_str().unwrap()),
        ("redirect_uri", callback),
        ("scope", "openid"),
        ("state", "return-to-portal"),
        ("screen_hint", "signup"),
        ("code_challenge_method", "S256"),
        (
            "code_challenge",
            "8FbKjzQ4hXUVt2Pucb0Yxn7dgq_7sB15G0fVK7qcf8o",
        ),
    ])
    .unwrap();
    let response = f
        .router
        .clone()
        .oneshot(
            Request::get(format!("/oauth/authorize?{request}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ticket = response.headers()["location"]
        .to_str()
        .unwrap()
        .split_once("request=")
        .unwrap()
        .1;
    let ready = person
        .post("authorize", json!({"request":ticket}), 200)
        .await;
    assert_eq!(ready["status"], "login");
    assert_eq!(ready["screen_hint"], "signup");
    assert_eq!(ready["app"]["accent"], "violet");
    assert!(
        !ready
            .to_string()
            .contains(client["secret"].as_str().unwrap())
    );
    let registered = person
        .post("auth/register", registration("SpringRain"), 200)
        .await;
    let decision = person
        .post("authorize", json!({"request":ticket}), 200)
        .await;
    assert_eq!(decision["status"], "redirect");
    let url = url::Url::parse(decision["redirect"].as_str().unwrap()).unwrap();
    assert!(url.query_pairs().any(|(k, _)| k == "code"));
    assert!(
        !url.query_pairs()
            .any(|(k, _)| matches!(k.as_ref(), "sub" | "id" | "token"))
    );
    assert_eq!(
        person.get("session", 200).await["user"]["id"],
        registered["user"]["id"]
    );
    config["accent"] = json!("unknown");
    admin.post("admin/apps/preview", config, 400).await;
    f.close().await;
}

#[path = "support/oidc.rs"]
mod oidc_contract;

#[path = "support/modes.rs"]
mod modes;

#[path = "support/roles.rs"]
mod roles;

#[path = "support/operator.rs"]
mod operator;

#[path = "support/mock.rs"]
mod public_mock;

#[path = "support/scroll.rs"]
mod scrolling;

#[path = "support/history.rs"]
mod account_history;

#[path = "support/protection.rs"]
mod protection;

#[path = "support/access.rs"]
mod offline_access;

#[path = "support/client_changes.rs"]
mod client_changes;

#[path = "support/sdk_registry.rs"]
mod sdk_registry;

#[path = "support/applications.rs"]
mod applications;

#[path = "support/app_tokens.rs"]
mod app_tokens;

#[path = "support/delegations.rs"]
mod delegations;

#[path = "support/protocol.rs"]
mod contracts;

#[path = "support/continuity.rs"]
mod continuity;
