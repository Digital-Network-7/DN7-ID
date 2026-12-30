use dn7_id::{Config, State, app};
include!("support/local.rs");
impl Instance {
    async fn owner(&self) -> Browser {
        self.enrolled_owner().await.0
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
    let mut admin = f.owner().await;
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
    let _admin = f.owner().await;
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
    let uri=user.post("account/keys/start",json!({"password":PASSWORD,"otp":generator.generate((chrono::Utc::now().timestamp()+30) as u64)}),200).await;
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
    let mut admin = f.owner().await;
    let mut employee = f.browser();
    let uid = employee
        .post("auth/register", registration("Employee1"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let group = admin
        .post(
            "admin/groups",
            json!({"code":"operator","name":"维护组"}),
            200,
        )
        .await;
    let gid = group["id"].as_str().unwrap();
    let redirect = "https://dist.example.org/callback";
    let spec = json!({"app_type":"internal","product":"分发服务","name":"管理端","environment":"production","policy":"any","groups":[gid],"enabled":true,"home":"https://dist.example.org/","callbacks":[redirect]});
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
    let r = begin().await;
    let denied = employee.post("authorize", json!({"request":r}), 200).await;
    assert_eq!(denied["status"], "denied");
    assert!(
        denied["redirect"]
            .as_str()
            .unwrap()
            .contains("error=access_denied")
    );
    assert_eq!(employee.get("session", 200).await["user"]["id"], uid);
    admin
        .post("admin/groups/member", json!({"id":gid,"user_id":uid}), 200)
        .await;
    admin
        .post("admin/groups/delete", json!({"id":gid}), 409)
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
    assert_eq!(info["groups"][0]["code"], "operator");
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
    assert_eq!(info["groups"][0]["code"], "operator");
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
        .post(
            "admin/groups",
            json!({"code":"manager","name":"管理组"}),
            200,
        )
        .await;
    let mut change = spec.clone();
    change["id"] = json!(cid);
    change["policy"] = json!("all");
    change["groups"] = json!([gid, other["id"]]);
    let sizing = admin.post("admin/apps/preview", change.clone(), 200).await;
    assert_eq!(sizing["lost"], 1);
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
    assert_eq!(check, json!({"active":false,"error":"access_denied"}));
    let events = protocol(&f.router, "/oauth/events", &auth, &[], 200).await;
    assert_eq!(events["items"][0]["type"], "access.changed");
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
    assert_eq!(
        protocol(
            &f.router,
            "/oauth/introspect",
            &auth,
            &[("token", token)],
            200
        )
        .await["error"],
        "access_denied"
    );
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
    let mut admin = f.owner().await;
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
            200,
        )
        .await;
    assert_eq!(
        person.get("session", 200).await["user"]["nickname"],
        "新名字"
    );
    let mut f1 = json!({"name":"站点","product":"下载","environment":"production","enabled":true,"policy":"open","home":"https://example.org","callbacks":["https://example.org/sso"]});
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
            json!({"id":uid,"action":"unban"}),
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
    let mut admin = f.owner().await;
    let mut person = f.browser();
    let id = person
        .post("auth/register", registration("ToRemove"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let client=admin.post("admin/apps",json!({"app_type":"internal","name":"销户回执","product":"文档","home":"https://notes.example.org/","callbacks":["https://notes.example.org/cb"],"policy":"open","enabled":true}),200).await;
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
    let mut admin = f.owner().await;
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
    let mut admin = f.owner().await;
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
    let id = groups["items"][0]["id"].clone();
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
        assert_eq!(r.headers()["x-frame-options"], "DENY");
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
        .env("DN7_BACKUP_KEY", folder.join("offline.agekey"))
        .env("DN7_BACKUP_RECIPIENT", folder.join("backup.pub"))
        .env("DN7_BACKUP_DIR", folder.join("first"))
        .env("DN7_BACKUP_REPLICA", folder.join("replica"))
        .env("DN7_OWNER_FILE", folder.join("recovery.json"))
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

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL, Redis and PostgreSQL client tools"]
async fn encrypted_backup_and_empty_database_restore() {
    let f = Instance::start().await;
    let mut owner = f.owner().await;
    oidc_contract::active_grant_for_backup(&f, &mut owner).await;
    let subject = modes::persistent_identity_for_backup(&f, &mut owner).await;
    let dir = case_dir();
    let run = |name| local_run(&f, &dir, name);
    let response = run("backup-keygen").output().unwrap();
    assert!(response.status.success(), "backup-keygen");
    assert!(!run("backup-keygen").output().unwrap().status.success());
    let response = run("backup").output().unwrap();
    assert!(response.status.success(), "backup");
    let file = std::fs::read_dir(dir.join("first"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let other = dir.join("replica").join(file.file_name().unwrap());
    let cipher = std::fs::read(&file).unwrap();
    assert!(cipher.starts_with(b"age-encryption.org/v1"));
    assert!(cipher == std::fs::read(other).unwrap());
    assert!(
        run("backup-verify")
            .arg(&file)
            .output()
            .unwrap()
            .status
            .success()
    );
    let db = format!("dn7test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE {db}"))
        .execute(&f.root)
        .await
        .unwrap();
    let mut url = url::Url::parse(&f.state.cfg.database).unwrap();
    url.set_path(&db);
    let restore = || {
        run("restore")
            .arg(&file)
            .env_remove("DN7_RESTORE_DATABASE_URL_FILE")
            .env("DN7_RESTORE_DATABASE_URL", url.as_str())
            .output()
            .unwrap()
    };
    assert!(restore().status.success(), "empty database restoration");
    let target = PgPool::connect(url.as_str()).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE owner")
            .fetch_one(&target)
            .await
            .unwrap(),
        "OwnerDemo"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM sessions)
            + (SELECT count(*) FROM app_sessions) + (SELECT count(*) FROM access_tokens)
            + (SELECT count(*) FROM consumed_refresh)
            + (SELECT count(*) FROM recovery_codes) + (SELECT count(*) FROM risk_exceptions)"
        )
        .fetch_one(&target)
        .await
        .unwrap(),
        0
    );
    let preserved:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pairwise_subjects p
        JOIN clients c ON c.sector=p.sector JOIN grants g ON g.user_id=p.user_id AND g.client_id=c.id
        WHERE p.subject::text=$1 AND p.user_id=10001 AND c.app_type='authorized'
          AND g.approved=ARRAY['profile'] AND g.decided @> ARRAY['profile','email'] AND g.revoked_at IS NULL)")
        .bind(subject).fetch_one(&target).await.unwrap();
    assert!(
        preserved,
        "restoration must keep the RP identity and privacy choices"
    );
    assert!(
        !restore().status.success(),
        "existing database must remain intact"
    );
    target.close().await;
    sqlx::query(&format!("DROP DATABASE {db}"))
        .execute(&f.root)
        .await
        .unwrap();
    assert_eq!(owner.get("session", 200).await["user"]["id"], 10001);
    f.close().await;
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
    let op = run("owner-recovery").output().unwrap();
    assert!(op.status.success(), "owner recovery begin");
    assert!(
        !run("owner-recovery").output().unwrap().status.success(),
        "no recovery file overwrite"
    );
    let local: Value =
        serde_json::from_slice(&std::fs::read(dir.join("recovery.json")).unwrap()).unwrap();
    let otp = totp_rs::TOTP::from_url(local["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    let mut confirm = run("owner-confirm")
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
    let seen=sqlx::query_scalar::<_,i64>("SELECT count(*) FROM audit WHERE action IN ('maintenance.owner_requested','security.recovered') AND user_id=10001").fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(seen, 2);
    drop(child);
    std::fs::remove_file(dir.join("keys.json")).unwrap();
    f.close().await;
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
    let copy = read("backup-url");
    assert!(service.contains("dn7_app:") && copy.contains("dn7_backup:"));
    let db = url::Url::parse(service.trim()).unwrap();
    let backup = url::Url::parse(copy.trim()).unwrap();
    assert!(db.password().is_some() && db.password() != backup.password());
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
            "offline.agekey",
            "redis-url",
            "backup-url",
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
#[ignore = "requires isolated local PostgreSQL, Redis, psql, pg_dump and pg_restore"]
async fn initial_sql_runtime_role_and_readonly_replica() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let f = Instance::start().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let db = format!("dn7test_{suffix}");
    let service = format!("app_{suffix}");
    let reader = format!("backup_{suffix}");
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
    let sql = read("init.sql")
        .replace("dn7id", &db)
        .replace("dn7_app", &service)
        .replace("dn7_backup", &reader)
        .replace("/run/secrets", private.to_str().unwrap());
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
    assert!(child.wait().unwrap().success(), "container init SQL");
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
    let read_url = login(&reader, "pg-backup");
    let check = PgPool::connect(&read_url).await.unwrap();
    let perms=sqlx::query_as::<_,(bool,bool,bool)>("SELECT has_table_privilege('users','SELECT'),has_table_privilege('users','UPDATE'),rolsuper FROM pg_roles WHERE rolname=current_user").fetch_one(&check).await.unwrap();
    assert_eq!(perms, (true, false, false));
    check.close().await;
    let backup = |action| {
        local_run(&f, &dir, action)
            .env("DATABASE_URL", &read_url)
            .env("DN7_BACKUP_RECIPIENT", private.join("backup.pub"))
            .output()
            .unwrap()
    };
    assert!(!backup("backup-health").status.success());
    assert!(backup("backup").status.success(), "read-only archival");
    let healthy = backup("backup-health").status.success();
    state.pool.close().await;
    sqlx::query(&format!("DROP DATABASE {db}"))
        .execute(&f.root)
        .await
        .unwrap();
    for role in [&service, &reader] {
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
    assert!(healthy, "fresh replica health check");
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn parallel_registration_and_independent_browser_sessions() {
    let f = Instance::start().await;
    let _ = f.owner().await;
    let mut desktop = f.browser();
    let mut two = f.browser();
    let mut three = f.browser();
    let mut four = f.browser();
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
async fn transfer_is_atomic_and_keeps_group_membership_independent() {
    let f = Instance::start().await;
    let (mut admin, original) = f.enrolled_owner().await;
    let mut successor = f.browser();
    let uid = successor
        .post("auth/register", registration("OrchidDesk"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let operator = admin
        .post(
            "admin/groups",
            json!({"name":"值班管理","code":"operator"}),
            200,
        )
        .await;
    admin
        .post(
            "admin/groups/member",
            json!({"id":operator["id"],"user_id":10001}),
            200,
        )
        .await;
    let result = successor
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let incoming = totp_rs::TOTP::from_url(result["uri"].as_str().unwrap()).unwrap();
    successor
        .post(
            "account/totp/finish",
            json!({"ticket":result["ticket"],"otp":incoming.generate_current().unwrap()}),
            200,
        )
        .await;
    successor.get("admin/overview", 403).await;
    let next = || chrono::Utc::now().timestamp() as u64 + 30;
    admin.post("admin/users/change",json!({"action":"transfer","id":uid,"confirm":true,"password":PASSWORD,"otp":original.generate(next())}),200).await;
    assert!(successor.get("session", 200).await["user"].is_null());
    assert!(admin.get("session", 200).await["user"].is_null());
    let owner = sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE owner")
        .fetch_all(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(owner, vec![uid]);
    let login = successor
        .post(
            "auth/login",
            json!({"login":uid.to_string(),"password":PASSWORD}),
            200,
        )
        .await;
    successor
        .post(
            "auth/second",
            json!({"ticket":login["ticket"],"otp":incoming.generate(next())}),
            200,
        )
        .await;
    let members = successor
        .get(
            &format!("admin/groups/{}", operator["id"].as_str().unwrap()),
            200,
        )
        .await;
    assert_eq!(members["items"][0]["id"], 10001);
    assert_eq!(members["items"].as_array().unwrap().len(), 1);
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
            json!({"app_type":"internal","product":"DN7","name":name,"policy":"open","enabled":true,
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
    let mut admin = f.owner().await;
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
    let _owner = f.owner().await;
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

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn security_key_full_registration_login_and_removal() {
    use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};
    let f = Instance::start().await;
    let _owner = f.owner().await;
    let mut person = f.browser();
    let user = person
        .post("auth/register", registration("SkyKeyUser"), 200)
        .await;
    let start = person
        .post("account/keys/start", json!({"password":PASSWORD}), 200)
        .await;
    let origin = url::Url::parse(ORIGIN).unwrap();
    let mut verifier = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let credential = verifier
        .do_registration(
            origin.clone(),
            serde_json::from_value(start["options"].clone()).unwrap(),
        )
        .unwrap();
    person
        .post(
            "account/keys/finish",
            json!({"ticket":start["ticket"],"credential":credential,"label":"本地测试密钥"}),
            200,
        )
        .await;
    assert_eq!(person.get("session", 200).await["user"]["keys"], 1);
    person.post("auth/logout", json!({}), 200).await;
    let login = person
        .post(
            "auth/login",
            json!({"login":"SkyKeyUser","password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(login["status"], "second");
    assert_eq!(login["keys"], true);
    let mut verify = |start: &Value| {
        let response = verifier
            .do_authentication(
                origin.clone(),
                serde_json::from_value(start["options"].clone()).unwrap(),
            )
            .unwrap();
        json!({"ticket":start["ticket"],"credential":response})
    };
    let auth = person
        .post("auth/key/start", json!({"ticket":login["ticket"]}), 200)
        .await;
    let session = person.post("auth/key/finish", verify(&auth), 200).await;
    assert_eq!(session["user"]["id"], user["user"]["id"]);
    let keys = person.get("account/keys", 200).await;
    assert_eq!(keys["items"][0]["label"], "本地测试密钥");
    let second = person.post("auth/key/start", json!({}), 200).await;
    let proof = person.post("auth/key/finish", verify(&second), 200).await;
    assert!(proof["proof"].is_string());
    person
        .post(
            "account/factors/remove",
            json!({"password":PASSWORD,"proof":proof["proof"],"id":keys["items"][0]["id"]}),
            200,
        )
        .await;
    assert_eq!(person.get("session", 200).await["user"]["keys"], 0);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn confirmed_security_incident_ends_every_device_and_records_a_notice() {
    let f = Instance::start().await;
    let mut admin = f.owner().await;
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
            json!({"target":"compromised","confirm":true}),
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
    let mut admin = f.owner().await;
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
    let mut admin = f.owner().await;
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
async fn registered_application_can_open_signup_without_granting_access() {
    let f = Instance::start().await;
    let mut admin = f.owner().await;
    let mut person = f.browser();
    let group = admin
        .post(
            "admin/groups",
            json!({"code":"publisher","name":"发布人"}),
            200,
        )
        .await;
    let callback = "https://portal.example.org/return";
    let mut config = json!({"app_type":"internal","product":"DN7","name":"发布平台","policy":"any","groups":[group["id"]],"enabled":true,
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
    assert_eq!(decision["status"], "denied");
    let url = url::Url::parse(decision["redirect"].as_str().unwrap()).unwrap();
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "error" && v == "access_denied")
    );
    assert!(
        !url.query_pairs()
            .any(|(k, _)| matches!(k.as_ref(), "code" | "sub" | "id" | "token"))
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

#[path = "support/mock.rs"]
mod public_mock;

#[path = "support/history.rs"]
mod account_history;

#[path = "support/protection.rs"]
mod protection;
