use super::*;

fn app_config(name: &str) -> Value {
    json!({"name":name,"home":format!("https://{name}.example.org/"),
        "callbacks":[format!("https://{name}.example.org/return")],"policy":"open","enabled":true})
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn registration_modes_default_to_authorized_and_lock_the_sector() {
    let f = Instance::start().await;
    let mut system_admin = f.system_admin().await;
    let mut site = app_config("library");
    site["required_scopes"] = json!(["profile", "email", "email"]);
    let result = system_admin.post("admin/apps", site.clone(), 200).await;
    let first = system_admin.get("admin/apps", 200).await["items"][0].clone();
    assert_eq!(first["app_type"], "authorized");
    assert_eq!(first["required_scopes"], json!(["email", "profile"]));
    assert_eq!(first["sector"], "library.example.org");
    assert!(first.get("secret_hash").is_none());
    assert_eq!(first["id"], result["id"]);
    let mut changed = first.clone();
    changed["app_type"] = json!("internal");
    changed["service_key"] = changed["name"].clone();
    changed["required_scopes"] = json!([]);
    system_admin.post("admin/apps/preview", changed, 409).await;
    let mut renamed = first.clone();
    renamed["callbacks"] = json!(["https://elsewhere.example.org/auth"]);
    system_admin.post("admin/apps/preview", renamed, 409).await;
    let mut update = first;
    update["description"] = json!("更新说明");
    let preview = system_admin
        .post("admin/apps/preview", update.clone(), 200)
        .await;
    update["preview"] = preview["preview"].clone();
    system_admin.post("admin/apps", update, 200).await;
    for (key, bad) in [
        ("app_type", json!("other")),
        ("required_scopes", json!(["groups"])),
        ("webhook", json!("https://library.example.org/events")),
        (
            "backchannel_logout_uri",
            json!("https://library.example.org/logout"),
        ),
        (
            "logout_callbacks",
            json!(["https://library.example.org/finish"]),
        ),
    ] {
        let mut invalid = app_config("invalid");
        invalid[key] = bad;
        system_admin.post("admin/apps", invalid, 400).await;
    }
    let mut own = app_config("home");
    own["app_type"] = json!("internal");
    own["service_key"] = own["name"].clone();
    own["required_scopes"] = json!(["email"]);
    system_admin.post("admin/apps", own.clone(), 400).await;
    own["required_scopes"] = json!([]);
    own["logout_callbacks"] = json!(["https://home.example.org/logout"]);
    system_admin.post("admin/apps", own, 200).await;
    let list = system_admin.get("admin/apps", 200).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 3);
    assert_eq!(list["items"][0]["app_type"], "internal");
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn registration_modes_preserve_legacy_credentials_and_grants() {
    let f = Instance::start().await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::raw_sql("CREATE SCHEMA previous; SET LOCAL search_path TO previous;")
        .execute(&mut *tx)
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for m in migrations.iter().filter(|m| m.version <= 10) {
        sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
    }
    // Version 10 still uses the original column. The upgrade exercises its rename.
    sqlx::raw_sql("INSERT INTO users(id,username,nickname,password_hash,terms,privacy,owner,totp)
       VALUES(10001,'LegacyUser','旧用户','fixture','1','1',true,'fixture');
       INSERT INTO clients(id,product,name,environment,secret_hash,previous_hash,home,callbacks,policy,enabled)
       VALUES ('legacy','test','old','production','original','previous','https://service.example.org',
            ARRAY['https://service.example.org/callback'],'open',true);
       INSERT INTO grants(client_id,user_id,approved,decided) VALUES('legacy',10001,ARRAY['email'],ARRAY['email']);")
        .execute(&mut *tx).await.unwrap();
    for m in migrations.iter().filter(|m| m.version > 10) {
        sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
    }
    let snapshot:Value=sqlx::query_scalar("SELECT jsonb_build_object('type',to_jsonb(c)->'app_type','existing',
           (c.secret_hash='original' AND c.previous_hash='previous' AND c.enabled AND g.user_id=10001 AND (SELECT system_admin FROM users WHERE id=g.user_id)))
           FROM clients c JOIN grants g ON c.id=g.client_id WHERE c.id='legacy'")
       .fetch_one(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    f.close().await;
    assert_eq!(snapshot, json!({"type":"internal","existing":true}));
}

use super::oidc_contract::{navigate, param};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use sha2::{Digest, Sha256};

struct Site {
    id: String,
    endpoint: &'static str,
    callback: String,
    auth: String,
    verifier: String,
}

impl Site {
    async fn register(system_admin: &mut Browser, form: Value) -> Self {
        let endpoint = if form["app_type"] == "internal" {
            "/oauth"
        } else {
            "/oidc"
        };
        let callback = form["callbacks"][0].as_str().unwrap().to_owned();
        let data = system_admin.post("admin/apps", form, 200).await;
        Self::from_credentials(endpoint, callback, &data)
    }
    fn from_credentials(endpoint: &'static str, callback: String, data: &Value) -> Self {
        let id = data["id"].as_str().unwrap().to_owned();
        let basic = STANDARD.encode(format!("{}:{}", id, data["secret"].as_str().unwrap()));
        Self {
            id,
            endpoint,
            callback,
            auth: format!("Basic {basic}"),
            verifier: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        }
    }
    async fn start(&self, b: &Browser, scopes: &str, prompt: &str, post: bool) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()));
        let mut params = vec![
            ("client_id", self.id.as_str()),
            ("redirect_uri", self.callback.as_str()),
            ("response_type", "code"),
            ("scope", scopes),
            ("state", "opaque-state"),
            ("nonce", "unique-nonce"),
            ("code_challenge_method", "S256"),
            ("code_challenge", challenge.as_str()),
        ];
        if !prompt.is_empty() {
            params.push(("prompt", prompt))
        }
        let r = navigate(b, &format!("{}/authorize", self.endpoint), post, &params).await;
        assert!(r.status().is_redirection(), "auth status {}", r.status());
        r.headers()["location"].to_str().unwrap().to_owned()
    }
    async fn request(&self, b: &Browser, scopes: &str, prompt: &str) -> String {
        param(&self.start(b, scopes, prompt, false).await, "request")
    }
    async fn exchange(&self, f: &Instance, code: &str, status: u16) -> Value {
        self.exchange_on(&f.router, code, status).await
    }
    async fn exchange_on(&self, router: &Router, code: &str, status: u16) -> Value {
        protocol(
            router,
            &format!("{}/token", self.endpoint),
            &self.auth,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.callback),
                ("code_verifier", &self.verifier),
            ],
            status,
        )
        .await
    }
    async fn inspect(&self, f: &Instance, tokens: &Value) -> Value {
        protocol(
            &f.router,
            &format!("{}/introspect", self.endpoint),
            &self.auth,
            &[
                ("token", tokens["access_token"].as_str().unwrap()),
                ("activity", "true"),
            ],
            200,
        )
        .await
    }
    async fn info(&self, f: &Instance, tokens: &Value) -> Value {
        protocol(
            &f.router,
            &format!("{}/userinfo", self.endpoint),
            &bearer(tokens),
            &[],
            200,
        )
        .await
    }
    async fn approve(&self, b: &mut Browser, scopes: &str, selected: Option<&[&str]>) -> String {
        let request = self.request(b, scopes, "").await;
        let mut answer = b.post("authorize", json!({"request":request}), 200).await;
        if self.id.starts_with("dn7_dev_") {
            assert_eq!(answer["status"], "debug_confirm");
            assert_eq!(answer["app"]["debug"], true);
            assert_eq!(answer["app"]["callback"], self.callback);
            answer = b
                .post(
                    "authorize",
                    json!({"request":request,"debug_confirm":true,"current":answer["current"]}),
                    200,
                )
                .await;
        }
        if let Some(approved) = selected {
            assert_eq!(answer["status"], "consent");
            answer = b
                .post(
                    "authorize",
                    json!({"request":request,"approved":approved,"current":answer["current"]}),
                    200,
                )
                .await;
        }
        assert_eq!(answer["status"], "redirect");
        let callback = answer["redirect"].as_str().unwrap();
        assert_eq!(param(callback, "state"), "opaque-state");
        assert_eq!(
            param(callback, "iss"),
            if self.endpoint == "/oidc" {
                format!("{ORIGIN}/oidc")
            } else {
                ORIGIN.to_string()
            }
        );
        param(callback, "code")
    }
}

// Use the service router connected as the restricted production role, including
// for code exchange and refresh. The normal fixture owns its database.
pub(super) async fn runtime_role_oidc(admin: &mut Browser) {
    let mut form = app_config("distribution");
    form["app_type"] = json!("internal");
    form["service_key"] = form["name"].clone();
    let site = Site::register(admin, form).await;
    let callback = "https://localhost:8443/admin/oidc/callback";
    let credentials = admin
        .post(
            "admin/apps/debug",
            json!({"id":site.id,"action":"enable","callbacks":[callback]}),
            200,
        )
        .await;
    let debug = Site::from_credentials("/oauth", callback.into(), &credentials);

    for client in [&site, &debug] {
        let mode = if client.id == site.id {
            "production"
        } else {
            "debug"
        };
        let report = protocol(
            &admin.router,
            "/api/v1/app/preflight",
            &client.auth,
            &[("environment", mode), ("redirect_uri", &client.callback)],
            200,
        )
        .await;
        assert_eq!(
            report,
            json!({"environment_matches":true,"redirect_uri_matches":true})
        );
        let code = client.approve(admin, "openid", None).await;
        let tokens = client.exchange_on(&admin.router, &code, 200).await;
        assert_eq!(claims(&tokens)["aud"], client.id);
        let refreshed = protocol(
            &admin.router,
            "/oauth/token",
            &client.auth,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ],
            200,
        )
        .await;
        assert!(refreshed["refresh_token"].is_string());
        assert!(refreshed["refresh_token"] != tokens["refresh_token"]);
        assert!(refreshed["access_token"] != tokens["access_token"]);
        let info = protocol(
            &admin.router,
            "/oauth/userinfo",
            &bearer(&refreshed),
            &[],
            200,
        )
        .await;
        assert_eq!(info["sub"], "10001");
    }
    // A pending debug code cannot outlive a pause, even if the parent resumes.
    let pending = debug.approve(admin, "openid", None).await;
    for (action, status, error) in [
        ("pause", 401, "invalid_client"),
        ("resume", 400, "invalid_grant"),
    ] {
        admin
            .post(
                "admin/apps/change",
                json!({"id":site.id,"action":action}),
                200,
            )
            .await;
        let denied = debug.exchange_on(&admin.router, &pending, status).await;
        assert_eq!(denied["error"], error);
    }

    // Both issuers share the locking queries, but only internal clients refresh.
    let external = Site::register(admin, app_config("forum")).await;
    let code = external.approve(admin, "openid", Some(&[])).await;
    let tokens = external.exchange_on(&admin.router, &code, 200).await;
    assert_eq!(claims(&tokens)["aud"], external.id);
    assert!(tokens.get("refresh_token").is_none());
}

fn bearer(tokens: &Value) -> String {
    format!("Bearer {}", tokens["access_token"].as_str().unwrap())
}
fn claims(tokens: &Value) -> Value {
    let payload = tokens["id_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}
async fn assert_internal_groups(f: &Instance, app: &Site, token: &Value, mut expected: Value) {
    expected
        .as_array_mut()
        .unwrap()
        .sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    assert_eq!(app.info(f, token).await["groups"], expected);
    let inspected = app.inspect(f, token).await;
    assert_eq!(inspected["active"], true);
    assert_eq!(inspected["groups"], expected);
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn live_groups_open_app_tracks_changes_on_the_same_token() {
    let (f, mut admin, mut user, drive, external) = sites().await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    let code = drive.approve(&mut user, "openid", None).await;
    let token = drive.exchange(&f, &code, 200).await;
    assert!(claims(&token).get("groups").is_none());
    assert_internal_groups(&f, &drive, &token, json!([])).await;

    let system = roles::administrator(&mut admin).await;
    let managers = roles::create(&mut admin, "网盘管理").await;
    let admin_group = json!({"id":managers["id"],"name":"网盘管理"});
    let new = admin
        .post(
            "admin/groups",
            json!({"name":"网盘开发","code":"admin","builtin":true}),
            200,
        )
        .await;
    let mut custom = json!({"id":new["id"],"name":"网盘开发"});
    for g in [&custom, &admin_group] {
        admin
            .post(
                "admin/groups/member",
                json!({"id":g["id"],"user_id":uid}),
                200,
            )
            .await;
    }
    assert_internal_groups(&f, &drive, &token, json!([admin_group, custom])).await;
    assert_eq!(drive.info(&f, &token).await["is_system_admin"], false);
    user.get("admin/groups", 403).await;
    let ext_code = external.approve(&mut user, "openid", Some(&[])).await;
    let ext = external.exchange(&f, &ext_code, 200).await;
    assert!(external.info(&f, &ext).await.get("groups").is_none());
    assert!(external.inspect(&f, &ext).await.get("groups").is_none());

    admin
        .post(
            "admin/groups/member",
            json!({"id":managers["id"],"user_id":uid,"remove":true}),
            200,
        )
        .await;
    custom["name"] = json!("网盘研发");
    admin.post("admin/groups", custom.clone(), 200).await;
    assert_internal_groups(&f, &drive, &token, json!([custom])).await;
    // The custom group was created with extra fields, neither can confer admin status.
    for response in [
        drive.info(&f, &token).await,
        drive.inspect(&f, &token).await,
    ] {
        assert!(response.get("admin").is_none() && response.get("super_admin").is_none());
        assert_eq!(response["is_system_admin"], false);
    }
    let fresh = drive.approve(&mut user, "openid", None).await;
    assert!(!fresh.is_empty());
    sqlx::query("UPDATE memberships SET expires_at=now() WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_internal_groups(&f, &drive, &token, json!([])).await;

    let events =
        "SELECT count(*) FROM outbox WHERE kind='groups.changed' AND user_id=$1 AND client_id=$2";
    let count = || {
        sqlx::query_scalar::<_, i64>(events)
            .bind(uid)
            .bind(&drive.id)
            .fetch_one(&f.state.pool)
    };
    let before = count().await.unwrap();
    dn7_id::jobs::clean(&f.state).await.unwrap();
    // The explicit update to an expired deadline already announced this loss.
    assert!(before > 0);
    assert_eq!(count().await.unwrap(), before);
    assert_internal_groups(&f, &drive, &token, json!([])).await;

    let system_admin_code = drive.approve(&mut admin, "openid", None).await;
    let system_admin = drive.exchange(&f, &system_admin_code, 200).await;
    assert_internal_groups(
        &f,
        &drive,
        &system_admin,
        json!([{"id":system["id"],"name":"系统管理员"}]),
    )
    .await;
    sqlx::query("UPDATE access_tokens SET expires_at=now() WHERE client_id=$1")
        .bind(&drive.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(
        drive.inspect(&f, &system_admin).await,
        json!({"active":false})
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_apps_keep_access_when_legacy_groups_change() {
    let (f, mut admin, mut user, _, _) = sites().await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    let dev = roles::create(&mut admin, "开发人员").await;
    let tester = roles::create(&mut admin, "内测用户").await;
    for g in [&dev, &tester] {
        admin
            .post(
                "admin/groups/member",
                json!({"id":g["id"],"user_id":uid}),
                200,
            )
            .await;
    }
    let mut apps = vec![];
    for policy in ["any", "all"] {
        let mut form = app_config(policy);
        form["policy"] = json!(policy);
        form["app_type"] = json!("internal");
        form["service_key"] = form["name"].clone();
        form["groups"] = json!([tester["id"]]);
        let app = Site::register(&mut admin, form).await;
        let code = app.approve(&mut user, "openid", None).await;
        let token = app.exchange(&f, &code, 200).await;
        assert_internal_groups(
            &f,
            &app,
            &token,
            json!([
                {"id":dev["id"],"name":"开发人员"},
                {"id":tester["id"],"name":"内测用户"}
            ]),
        )
        .await;
        apps.push((app, token));
    }
    admin
        .post(
            "admin/groups/member",
            json!({"id":tester["id"],"user_id":uid,"remove":true}),
            200,
        )
        .await;
    for (app, token) in apps {
        assert_internal_groups(
            &f,
            &app,
            &token,
            json!([{"id":dev["id"],"name":"开发人员"}]),
        )
        .await;
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn live_groups_events_only_reach_current_internal_grants() {
    let (f, mut admin, mut user, drive, external) = sites().await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    let mut form = app_config("hook");
    form["app_type"] = json!("internal");
    form["service_key"] = form["name"].clone();
    form["webhook"] = json!("https://hook.example.org/events");
    let hook = Site::register(&mut admin, form).await;
    let mut retired = app_config("retired");
    retired["app_type"] = json!("internal");
    retired["service_key"] = retired["name"].clone();
    let retired = Site::register(&mut admin, retired).await;
    sqlx::query("INSERT INTO grants(user_id,client_id,revoked_at) SELECT $1,id,CASE WHEN id=$2 THEN now() END FROM clients WHERE login_enabled")
        .bind(uid).bind(&retired.id).execute(&f.state.pool).await.unwrap();
    let group = roles::create(&mut admin, "开发人员").await;
    let changed = json!({"id":group["id"],"name":"开发团队"});
    admin
        .post(
            "admin/groups/member",
            json!({"id":group["id"],"user_id":uid}),
            200,
        )
        .await;
    admin.post("admin/groups", changed, 200).await;
    admin
        .post("admin/groups/delete", json!({"id":group["id"]}), 200)
        .await;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT client_id,state,payload FROM outbox WHERE kind='groups.changed' AND user_id=$1",
    )
    .bind(uid)
    .fetch_all(&f.state.pool)
    .await
    .unwrap();
    for (app, state) in [(&drive, "waiting"), (&hook, "queued")] {
        assert_eq!(
            rows.iter()
                .filter(|(id, s, data)| id == &app.id && s == state && data == "{}")
                .count(),
            3
        );
    }
    assert!(
        rows.iter()
            .all(|(id, _, _)| id != &external.id && id != &retired.id)
    );
    assert_eq!(rows.len(), 6);
    let false_alarms: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE kind='access.changed' AND user_id=$1",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(false_alarms, 0);
    f.close().await;
}

async fn sites() -> (Instance, Browser, Browser, Site, Site) {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut first = app_config("internal");
    first["app_type"] = json!("internal");
    first["service_key"] = first["name"].clone();
    let own = Site::register(&mut admin, first).await;
    let site = Site::register(&mut admin, app_config("forum")).await;
    let mut user = f.browser();
    user.post("auth/register", registration("CloudLake"), 200)
        .await;
    (f, admin, user, own, site)
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn dual_issuer_discovery_and_client_boundaries() {
    let (f, _, b, own, site) = sites().await;
    let primary = protocol(&f.router, "/.well-known/openid-configuration", "", &[], 200).await;
    let partner = protocol(
        &f.router,
        "/oidc/.well-known/openid-configuration",
        "",
        &[],
        200,
    )
    .await;
    assert_eq!(primary["issuer"], ORIGIN);
    assert_eq!(primary["end_session_endpoint"], format!("{ORIGIN}/logout"));
    assert_eq!(partner["issuer"], format!("{ORIGIN}/oidc"));
    assert_eq!(partner["subject_types_supported"], json!(["pairwise"]));
    assert_eq!(
        partner["grant_types_supported"],
        json!(["authorization_code"])
    );
    assert_eq!(
        partner["scopes_supported"],
        json!(["openid", "profile", "email", "registered"])
    );
    assert!(partner.get("end_session_endpoint").is_none());
    assert!(partner.get("backchannel_logout_supported").is_none());
    for key in [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
        "introspection_endpoint",
        "revocation_endpoint",
    ] {
        assert!(
            partner[key]
                .as_str()
                .unwrap()
                .starts_with(&format!("{ORIGIN}/oidc/"))
        );
    }
    for (rp, other) in [(&own, &site), (&site, &own)] {
        let wrong = navigate(
            &b,
            &format!("{}/authorize", other.endpoint),
            false,
            &[("client_id", &rp.id), ("redirect_uri", &rp.callback)],
        )
        .await;
        assert_eq!(wrong.status(), 400);
        assert!(wrong.headers().get("location").is_none());
        for path in ["token", "introspect", "revoke"] {
            assert_eq!(
                protocol(
                    &f.router,
                    &format!("{}/{path}", other.endpoint),
                    &rp.auth,
                    &[("token", "unrelated")],
                    401
                )
                .await["error"],
                "invalid_client"
            );
        }
        assert_eq!(
            protocol(
                &f.router,
                &format!("{}/revoke", rp.endpoint),
                &rp.auth,
                &[("token_type_hint", "access_token")],
                400
            )
            .await["error"],
            "invalid_request"
        );
    }
    for path in ["/oidc/logout", "/oidc/events", "/oidc/watch"] {
        protocol(&f.router, path, "", &[], 404).await;
    }
    protocol(&f.router, "/oauth/events", &site.auth, &[], 401).await;
    let logout = navigate(&b, "/logout", false, &[("client_id", &site.id)]).await;
    assert_eq!(logout.status(), 400);
    for scope in [
        "openid groups",
        "openid logout",
        "openid contacts.read",
        "openid profile.write",
        "openid offline_access",
    ] {
        assert_eq!(
            param(&site.start(&b, scope, "", false).await, "error"),
            "invalid_scope"
        );
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn dual_issuer_claims_isolation_and_shared_session() {
    let (f, mut admin, mut b, own, site) = sites().await;
    let me = b.get("session", 200).await["user"].clone();
    let first = own
        .approve(
            &mut b,
            "openid email registered profile.write contacts.read",
            None,
        )
        .await;
    let internal = own.exchange(&f, &first, 200).await;
    let details = own.info(&f, &internal).await;
    assert_eq!(details["id"], me["id"]);
    assert_eq!(details["groups"], json!([]));
    assert!(details["registered_at"].is_string());
    assert!(internal["refresh_token"].is_string());
    let silent = site.start(&b, "openid", "none", false).await;
    assert_eq!(param(&silent, "error"), "consent_required");
    let code = site.approve(&mut b, "openid", Some(&[])).await;
    assert_eq!(own.exchange(&f, &code, 400).await["error"], "invalid_grant");
    let token = site.exchange(&f, &code, 200).await;
    assert_eq!(token["scope"], "openid");
    assert!(token.get("refresh_token").is_none());
    let id = claims(&token);
    assert!(id.get("sid").is_none());
    assert!(id.get("id").is_none());
    assert_eq!(id["nonce"], "unique-nonce");
    assert_eq!(id["iss"], format!("{ORIGIN}/oidc"));
    assert_eq!(id["aud"], site.id);
    let sub = id["sub"].as_str().unwrap();
    assert!(Uuid::parse_str(sub).is_ok());
    assert_eq!(site.info(&f, &token).await, json!({"sub":sub}));
    let current = site.inspect(&f, &token).await;
    assert_eq!(current["sub"], sub);
    assert_eq!(current["iss"], id["iss"]);
    assert!(current.get("sid").is_none());
    assert_eq!(
        param(&site.start(&b, "openid", "none", false).await, "error"),
        "interaction_required"
    );
    assert_eq!(
        protocol(
            &f.router,
            "/oidc/token",
            &site.auth,
            &[("grant_type", "refresh_token"), ("refresh_token", "opaque")],
            400
        )
        .await["error"],
        "unsupported_grant_type"
    );
    protocol(&f.router, "/oidc/userinfo", &bearer(&internal), &[], 401).await;
    for target in ["/oauth/userinfo", "/api/v1/app/users/10001"] {
        protocol(&f.router, target, &bearer(&token), &[], 401).await;
    }
    assert_eq!(site.inspect(&f, &internal).await, json!({"active":false}));
    let more = site
        .approve(
            &mut b,
            "openid profile registered email",
            Some(&["profile", "registered"]),
        )
        .await;
    let info = site.info(&f, &site.exchange(&f, &more, 200).await).await;
    assert_eq!(info["sub"], sub);
    assert_eq!(info["nickname"], me["nickname"]);
    assert!(info["registered_at"].is_string());
    for private in [
        "id",
        "preferred_username",
        "mfa_enabled",
        "groups",
        "email",
        "email_verified",
        "sid",
    ] {
        assert!(info.get(private).is_none(), "unexpected {private}");
    }
    let reuse = site
        .approve(&mut b, "openid profile registered email", None)
        .await;
    let reused = site.exchange(&f, &reuse, 200).await;
    assert_eq!(reused["scope"], "openid profile registered");
    assert_eq!(site.info(&f, &token).await, json!({"sub":sub}));
    let other = Site::register(&mut admin, app_config("archive")).await;
    let separate = other.approve(&mut b, "openid", Some(&[])).await;
    let separate = other.exchange(&f, &separate, 200).await;
    assert_ne!(claims(&separate)["sub"], sub);
    b.post("auth/logout", json!({}), 200).await;
    assert_eq!(site.inspect(&f, &token).await, json!({"active":false}));
    assert_eq!(own.inspect(&f, &internal).await["active"], false);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn dual_issuer_required_email_partial_consent_and_switch() {
    let (f, mut admin, mut user, own, _) = sites().await;
    let mut cfg = app_config("board");
    cfg["required_scopes"] = json!(["email"]);
    let board = Site::register(&mut admin, cfg).await;
    let me = user.get("session", 200).await["user"].clone();
    let uid = me["id"].as_i64().unwrap();
    let missing = board.start(&user, "openid profile", "", false).await;
    assert_eq!(param(&missing, "error"), "invalid_scope");
    let scopes = "openid email profile";
    let req = board.request(&user, scopes, "").await;
    let email = user.post("authorize", json!({"request":req}), 200).await;
    assert_eq!(email["status"], "verify_email");
    assert_eq!(email["app"]["domain"], "board.example.org");
    assert_eq!(email["app"]["app_type"], "authorized");
    let blocked = user
        .post(
            "authorize",
            json!({"request":req,"approved":["email"],"current":me["current"]}),
            200,
        )
        .await;
    assert_eq!(blocked["status"], "verify_email");
    sqlx::query("UPDATE users SET email='tester@example.org' WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let consent = user.post("authorize", json!({"request":req}), 200).await;
    assert_eq!(consent["status"], "consent");
    assert_eq!(consent["required"], json!(["email"]));
    assert_eq!(consent["scopes"], json!(["email", "profile"]));
    let refusal = user
        .post(
            "authorize",
            json!({"request":req,"approved":["profile"],"current":me["current"]}),
            200,
        )
        .await;
    assert_eq!(
        param(refusal["redirect"].as_str().unwrap(), "error"),
        "access_denied"
    );
    assert_eq!(
        user.get("session", 200).await["user"]["current"],
        me["current"]
    );
    let code = board.approve(&mut user, scopes, Some(&["email"])).await;
    let t = board.exchange(&f, &code, 200).await;
    let details = board.info(&f, &t).await;
    assert_eq!(details["email"], "tester@example.org");
    assert_eq!(details["email_verified"], true);
    assert!(details.get("nickname").is_none());
    let req = board
        .request(&user, "openid email profile registered", "")
        .await;
    let add = user.post("authorize", json!({"request":req}), 200).await;
    assert_eq!(add["scopes"], json!(["registered"]));
    assert_eq!(add["approved"], json!(["email"]));
    let cancel = user
        .post("authorize", json!({"request":req,"cancel":true}), 200)
        .await;
    assert_eq!(cancel["status"], "denied");
    assert_eq!(board.inspect(&f, &t).await["active"], true);
    let own_code = own.approve(&mut user, "openid", None).await;
    let own_token = own.exchange(&f, &own_code, 200).await;
    let req = board.request(&user, scopes, "consent").await;
    let review = user.post("authorize", json!({"request":req}), 200).await;
    assert_eq!(review["scopes"], json!(["email", "profile"]));
    let mut switch = json!({"request":req,"switch_account":true,"current":review["current"]});
    user.post("authorize", switch.clone(), 400).await;
    assert_eq!(own.inspect(&f, &own_token).await["active"], true);
    switch["confirmed"] = json!(true);
    assert_eq!(user.post("authorize", switch, 200).await["status"], "login");
    assert_eq!(own.inspect(&f, &own_token).await["active"], false);
    assert_eq!(board.inspect(&f, &t).await["active"], false);
    assert!(user.get("session", 200).await["user"].is_null());
    user.post("auth/register", registration("GlassBridge"), 200)
        .await;
    assert_eq!(
        user.post("authorize", json!({"request":req}), 200).await["status"],
        "verify_email"
    );
    user.post(
        "authorize",
        json!({"request":req,"current":me["current"],"approved":["email"]}),
        400,
    )
    .await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn dual_issuer_cross_site_post_and_current_browser_confirmation() {
    let (f, _, mut b, own, site) = sites().await;
    let guest = f.browser();
    for rp in [&site, &own] {
        let next = rp.start(&guest, "openid", "none", true).await;
        assert!(next.starts_with(&format!("{}/resume?", rp.endpoint)));
        let request = param(&next, "request");
        let resume = navigate(
            &b,
            &format!("{}/resume", rp.endpoint),
            false,
            &[("request", &request)],
        )
        .await;
        assert_eq!(resume.status(), 303);
        let target = resume.headers()["location"].to_str().unwrap();
        if rp.endpoint == "/oidc" {
            assert_eq!(param(target, "error"), "consent_required");
        } else {
            assert!(!param(target, "code").is_empty());
        }
    }
    let code = own.approve(&mut b, "openid", None).await;
    let t = own.exchange(&f, &code, 200).await;
    let call = |token: String| {
        Request::post("/api/v1/app/logout")
            .header("authorization", token)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap()
    };
    let pending = f.router.clone().oneshot(call(bearer(&t))).await.unwrap();
    assert_eq!(pending.status(), 200);
    let info: Value =
        serde_json::from_slice(&to_bytes(pending.into_body(), 16384).await.unwrap()).unwrap();
    let ticket = param(info["url"].as_str().unwrap(), "request");
    assert_eq!(own.inspect(&f, &t).await["active"], true);
    let preview = b
        .post("logout/confirm", json!({"request":ticket}), 200)
        .await;
    assert_eq!(preview["status"], "confirm");
    b.post(
        "logout/confirm",
        json!({"request":ticket,"current":preview["current"],"confirmed":true}),
        200,
    )
    .await;
    assert_eq!(own.inspect(&f, &t).await["active"], false);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn renewed_consent_never_expands_old_tokens() {
    let (f, _, mut b, _, rp) = sites().await;
    let mut issued = Vec::new();
    for approve in [true, false, true] {
        let ticket = rp.request(&b, "openid registered", "consent").await;
        let choice = b.post("authorize", json!({"request":ticket}), 200).await;
        assert_eq!(choice["status"], "consent");
        let answer = if approve {
            json!(["registered"])
        } else {
            json!([])
        };
        let result = b
            .post(
                "authorize",
                json!({"request":ticket,"approved":answer,"current":choice["current"]}),
                200,
            )
            .await;
        let code = param(result["redirect"].as_str().unwrap(), "code");
        let token = rp.exchange(&f, &code, 200).await;
        assert_eq!(
            token["scope"]
                .as_str()
                .unwrap()
                .split_whitespace()
                .any(|s| s == "registered"),
            approve
        );
        issued.push(token);
    }
    for (i, t) in issued.iter().enumerate() {
        let info = protocol(
            &f.router,
            "/oidc/userinfo",
            &format!("Bearer {}", t["access_token"].as_str().unwrap()),
            &[],
            200,
        )
        .await;
        assert_eq!(info.get("registered_at").is_some(), i == 2);
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn association_revocation_controls_all_sessions_and_pending_codes() {
    let (f, _, mut b, own, site) = sites().await;
    let mut second = f.browser();
    second
        .post(
            "auth/login",
            json!({"login":"CloudLake","password":PASSWORD}),
            200,
        )
        .await;
    let code = own.approve(&mut b, "openid contacts.read", None).await;
    let internal = own.exchange(&f, &code, 200).await;
    let scopes = "openid profile registered";
    let a = site
        .approve(&mut b, scopes, Some(&["profile", "registered"]))
        .await;
    let first = site.exchange(&f, &a, 200).await;
    let sub = claims(&first)["sub"].clone();
    let pending = site.approve(&mut second, scopes, None).await;
    let d = site.approve(&mut second, scopes, None).await;
    let other = site.exchange(&f, &d, 200).await;
    let apps = b.get("account/grants?view=authorized", 200).await;
    assert_eq!(apps["items"].as_array().unwrap().len(), 1);
    assert_eq!(apps["items"][0]["id"], site.id);
    let inside = b.get("account/grants?view=internal", 200).await;
    assert_eq!(inside["items"].as_array().unwrap().len(), 1);
    assert_eq!(inside["items"][0]["id"], own.id);
    b.post(
        "account/revoke",
        json!({"client_id":own.id,"scope":"all","confirm":true}),
        403,
    )
    .await;
    b.post(
        "account/revoke",
        json!({"client_id":site.id,"scope":"registered"}),
        200,
    )
    .await;
    assert!(site.info(&f, &first).await.get("registered_at").is_none());
    assert!(site.info(&f, &other).await.get("registered_at").is_none());
    assert_eq!(
        site.exchange(&f, &pending, 400).await["error"],
        "invalid_grant"
    );
    let pending = site.approve(&mut b, scopes, None).await;
    let full = json!({"client_id":site.id,"scope":"all","confirm":true});
    b.post(
        "account/revoke",
        json!({"client_id":site.id,"scope":"all"}),
        400,
    )
    .await;
    b.post("account/revoke", full, 200).await;
    for t in [&first, &other] {
        assert_eq!(site.inspect(&f, t).await, json!({"active":false}));
    }
    assert_eq!(own.inspect(&f, &internal).await["active"], true);
    assert_eq!(
        b.get("account/grants?view=authorized", 200).await["items"],
        json!([])
    );
    let next = site.approve(&mut b, scopes, Some(&["registered"])).await;
    assert_eq!(claims(&site.exchange(&f, &next, 200).await)["sub"], sub);
    assert_eq!(
        site.exchange(&f, &pending, 400).await["error"],
        "invalid_grant"
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn association_password_change_keeps_consent_incident_clears_it() {
    let (f, mut admin, mut b, own, _) = sites().await;
    let mut form = app_config("project");
    form["required_scopes"] = json!(["profile"]);
    let site = Site::register(&mut admin, form).await;
    let scopes = "openid profile";
    own.approve(&mut b, "openid", None).await;
    let auth = site.approve(&mut b, scopes, Some(&["profile"])).await;
    let original = site.exchange(&f, &auth, 200).await;
    b.post(
        "account/revoke",
        json!({"client_id":site.id,"scope":"profile"}),
        409,
    )
    .await;
    let next = "new-test-password-2026";
    b.post(
        "account/password",
        json!({"password":PASSWORD,"new_password":next,"confirm":next}),
        200,
    )
    .await;
    assert_eq!(site.inspect(&f, &original).await["active"], false);
    b.post(
        "auth/login",
        json!({"login":"CloudLake","password":next}),
        200,
    )
    .await;
    let auth = site.approve(&mut b, scopes, None).await;
    let renewed = site.exchange(&f, &auth, 200).await;
    b.post(
        "account/exit",
        json!({"target":"compromised","confirm":true,"password":next}),
        200,
    )
    .await;
    assert_eq!(site.inspect(&f, &renewed).await["active"], false);
    b.post(
        "auth/login",
        json!({"login":"CloudLake","password":next}),
        200,
    )
    .await;
    assert_eq!(
        b.get("account/grants?view=authorized", 200).await["items"],
        json!([])
    );
    assert_eq!(
        b.get("account/grants?view=internal", 200).await["items"][0]["id"],
        own.id
    );
    let next = site.approve(&mut b, scopes, Some(&["profile"])).await;
    assert_eq!(
        claims(&site.exchange(&f, &next, 200).await)["sub"],
        claims(&original)["sub"]
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn association_deletion_produces_private_tasks_even_for_revoked_grants() {
    let (f, mut admin, mut b, own, site) = sites().await;
    let me = b.get("session", 200).await["user"].clone();
    let uid = me["id"].as_i64().unwrap();
    own.approve(&mut b, "openid", None).await;
    let auth = site.approve(&mut b, "openid", Some(&[])).await;
    let t = site.exchange(&f, &auth, 200).await;
    let sub = claims(&t)["sub"].clone();
    b.get("admin/jobs?view=manual", 403).await;
    b.post(
        "account/revoke",
        json!({"client_id":site.id,"scope":"all","confirm":true}),
        200,
    )
    .await;
    b.post(
        "account/delete",
        json!({"password":PASSWORD,"confirm":true}),
        200,
    )
    .await;
    admin.post("admin/jobs/run", json!({}), 200).await;
    assert_eq!(
        admin.get("admin/jobs?view=manual", 200).await["items"],
        json!([])
    );
    sqlx::query("UPDATE users SET deleting_at=now()-interval '16 days' WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    admin.post("admin/jobs/run", json!({}), 200).await;
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox WHERE client_id=$1")
        .bind(&site.id)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(queued, 0);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pairwise_subjects WHERE user_id=$1")
            .bind(uid)
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    let tasks = admin.get("admin/jobs?view=manual", 200).await;
    assert_eq!(tasks["items"].as_array().unwrap().len(), 1);
    let task = &tasks["items"][0];
    assert_eq!(task["subject"], sub);
    assert_eq!(task["client_id"], site.id);
    assert!(task.get("user_id").is_none());
    let notices = protocol(&f.router, "/oauth/events", &own.auth, &[], 200).await;
    assert_eq!(notices["items"][0]["type"], "account.removed");
    let internal = notices["items"][0]["id"].clone();
    admin
        .post(
            "admin/jobs/resolve",
            json!({"id":internal,"result":"deleted","confirm":true}),
            409,
        )
        .await;
    admin
        .post(
            "admin/jobs/resolve",
            json!({"id":task["id"],"result":"deleted"}),
            400,
        )
        .await;
    let report = json!({"id":task["id"],"result":"anonymized","confirm":true});
    admin.post("admin/jobs/resolve", report.clone(), 200).await;
    admin.post("admin/jobs/resolve", report, 409).await;
    assert_eq!(
        admin.get("admin/jobs?view=manual", 200).await["items"],
        json!([])
    );
    let logs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit WHERE user_id=$1 AND action='account.cleanup_report'",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(logs, 1);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn removed_migration_parameter_does_not_create_a_client() {
    let (f, mut admin, mut b, own, _) = sites().await;
    let code = own.approve(&mut b, "openid", None).await;
    let active = own.exchange(&f, &code, 200).await;
    let mut target = app_config("new-forum");
    target["migration_from"] = json!(own.id);
    admin.post("admin/apps/preview", target.clone(), 400).await;
    target["enabled"] = json!(false);
    target["app_type"] = json!("internal");
    target["service_key"] = target["name"].clone();
    admin.post("admin/apps", target.clone(), 400).await;
    target["app_type"] = json!("authorized");
    admin.post("admin/apps", target, 400).await;
    let apps = admin.get("admin/apps", 200).await;
    assert_eq!(
        apps["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["builtin"] == false)
            .count(),
        2
    );
    for app in apps["items"].as_array().unwrap() {
        assert!(app.get("environment").is_none());
        assert!(app.get("secret").is_none());
    }
    assert_eq!(own.inspect(&f, &active).await["active"], true);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn online_authorization_admission_and_activity_are_independent() {
    let (f, mut admin, mut b, own, _) = sites().await;
    let me = b.get("session", 200).await["user"].clone();
    let uid = me["id"].as_i64().unwrap();
    let role = admin
        .post("admin/groups", json!({"name":"编辑"}), 200)
        .await;
    let mut form = app_config("news");
    form["policy"] = json!("any");
    form["groups"] = json!([role["id"]]);
    let site = Site::register(&mut admin, form).await;
    let mut visitor = f.browser();
    let req = site.request(&visitor, "openid", "").await;
    let login = visitor.post("authorize", json!({"request":req}), 200).await;
    assert_eq!(login["status"], "login");
    visitor
        .post("auth/register", registration("Foxtail"), 200)
        .await;
    let denied = visitor.post("authorize", json!({"request":req}), 200).await;
    assert_eq!(
        param(denied["redirect"].as_str().unwrap(), "error"),
        "access_denied"
    );
    assert!(!param(&own.start(&visitor, "openid", "none", false).await, "code").is_empty());
    let add = json!({"id":role["id"],"user_id":uid});
    admin.post("admin/groups/member", add.clone(), 200).await;
    let code = site
        .approve(&mut b, "openid profile", Some(&["profile"]))
        .await;
    let token = site.exchange(&f, &code, 200).await;
    let when = "SELECT last_seen FROM sessions WHERE user_id=$1";
    let idle: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(when)
        .bind(uid)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    let introspection = site.inspect(&f, &token).await;
    assert_eq!(introspection["active"], true);
    assert!(introspection.get("groups").is_none());
    assert!(site.info(&f, &token).await.get("groups").is_none());
    let pending = site.approve(&mut b, "openid profile", None).await;
    let after: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(when)
        .bind(uid)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(after, idle);
    admin
        .post(
            "admin/groups/member",
            json!({"id":role["id"],"user_id":uid,"remove":true}),
            200,
        )
        .await;
    assert_eq!(site.inspect(&f, &token).await, json!({"active":false}));
    let response = f
        .router
        .clone()
        .oneshot(
            Request::get("/oidc/userinfo")
                .header("authorization", bearer(&token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    assert!(
        response.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
    let failed = site.exchange(&f, &pending, 400).await;
    assert_eq!(failed["error"], "invalid_grant");
    assert!(failed.get("dn7_reason").is_none());
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox WHERE client_id=$1")
        .bind(&site.id)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(events, 0);
    admin.post("admin/groups/member", add, 200).await;
    sqlx::query("UPDATE sessions SET last_seen=now()-interval '8 days' WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(site.inspect(&f, &token).await, json!({"active":false}));
    protocol(&f.router, "/oidc/userinfo", &bearer(&token), &[], 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn online_authorization_same_sector_stable_subject_separate_approvals() {
    let (f, mut admin, mut b, own, site) = sites().await;
    let user = b.get("session", 200).await["user"].clone();
    let uid = user["id"].as_i64().unwrap();
    let mut other = app_config("site-two");
    other["callbacks"] = json!(["https://forum.example.org/other"]);
    let second = Site::register(&mut admin, other).await;
    let first = site
        .approve(&mut b, "openid profile", Some(&["profile"]))
        .await;
    let token = site.exchange(&f, &first, 200).await;
    let second_code = second.approve(&mut b, "openid", Some(&[])).await;
    let later = second.exchange(&f, &second_code, 200).await;
    assert_eq!(claims(&token)["sub"], claims(&later)["sub"]);
    assert_eq!(second.inspect(&f, &token).await, json!({"active":false}));
    assert_eq!(
        second.info(&f, &later).await,
        json!({"sub":claims(&token)["sub"]})
    );
    let id_ref = Uuid::new_v4();
    let url = format!("{ORIGIN}/api/v1/avatars/{id_ref}");
    sqlx::query("INSERT INTO avatars(user_id,ref,image) VALUES($1,$2,$3)")
        .bind(uid)
        .bind(id_ref)
        .bind(vec![1_u8, 2, 3])
        .execute(&f.state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET avatar=$2 WHERE id=$1")
        .bind(uid)
        .bind(&url)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let info = site.info(&f, &token).await;
    assert_ne!(info["picture"], url);
    let picture = info["picture"]
        .as_str()
        .unwrap()
        .strip_prefix(ORIGIN)
        .unwrap();
    let load = || {
        f.router
            .clone()
            .oneshot(Request::get(picture).body(Body::empty()).unwrap())
    };
    assert_eq!(load().await.unwrap().status(), 200);
    let code = own.approve(&mut admin, "openid contacts.read", None).await;
    let management = own.exchange(&f, &code, 200).await;
    let target = format!("/api/v1/app/users/{uid}");
    protocol(&f.router, &target, &bearer(&management), &[], 404).await;
    own.approve(&mut b, "openid", None).await;
    assert_eq!(
        protocol(&f.router, &target, &bearer(&management), &[], 200).await["id"],
        uid
    );
    for path in [
        "/api/v1/app/profile",
        "/api/v1/app/logout",
        "/api/v1/app/account-link",
    ] {
        let res = f
            .router
            .clone()
            .oneshot(
                Request::post(path)
                    .header("authorization", bearer(&token))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 401);
    }
    b.post(
        "account/revoke",
        json!({"client_id":site.id,"scope":"profile"}),
        200,
    )
    .await;
    assert_eq!(load().await.unwrap().status(), 403);
    assert_eq!(second.inspect(&f, &later).await["active"], true);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn preflight_checks_internal_credentials_without_grants_or_sessions() {
    let (f, mut admin, _, drive, forum) = sites().await;
    let path = "/api/v1/app/preflight";
    let request = [
        ("environment", "production"),
        ("redirect_uri", drive.callback.as_str()),
    ];
    for auth in ["", "Bearer example", &forum.auth] {
        assert_eq!(
            protocol(&f.router, path, auth, &request, 401).await["error"],
            "invalid_client"
        );
    }
    assert_eq!(
        protocol(&f.router, path, &drive.auth, &request, 200).await,
        json!({"environment_matches":true,"redirect_uri_matches":true})
    );
    for extra in [
        ("environment", "production"),
        ("client_secret", "test"),
        ("other", ""),
        ("redirect_uri", "http://unused"),
    ] {
        protocol(
            &f.router,
            path,
            &drive.auth,
            &[request[0], request[1], extra],
            400,
        )
        .await;
    }
    let callback = "https://localhost:5173/finish";
    let creds = admin
        .post(
            "admin/apps/debug",
            json!({"id":drive.id,"action":"enable","callbacks":[callback]}),
            200,
        )
        .await;
    let debug = Site::from_credentials("/oauth", callback.into(), &creds);
    let local = [
        ("environment", "debug"),
        ("redirect_uri", callback),
        ("webhook", ""),
        ("backchannel_logout_uri", "https://drive.example.org/logout"),
        ("post_logout_redirect_uri", ""),
    ];
    assert_eq!(
        protocol(&f.router, path, &debug.auth, &local, 200).await,
        json!({
            "environment_matches":true,"redirect_uri_matches":true,"webhook_matches":true,
            "backchannel_logout_uri_matches":false,"post_logout_redirect_uri_matches":true
        })
    );
    assert_eq!(
        protocol(&f.router, path, &debug.auth, &request, 200).await,
        json!({"environment_matches":false,"redirect_uri_matches":false})
    );
    let none=sqlx::query_scalar::<_,bool>("SELECT NOT EXISTS(SELECT FROM grants) AND NOT EXISTS(SELECT FROM app_sessions) AND NOT EXISTS(SELECT FROM access_tokens)").fetch_one(&f.state.pool).await.unwrap();
    assert!(none);
    admin
        .post(
            "admin/apps/change",
            json!({"id":drive.id,"action":"pause"}),
            200,
        )
        .await;
    protocol(&f.router, path, &drive.auth, &request, 401).await;
    protocol(&f.router, path, &debug.auth, &local, 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_group_directory_requires_only_enabled_internal_credentials() {
    let (f, mut admin, _, drive, forum) = sites().await;
    let path = "/api/v1/app/groups";
    let read = || protocol(&f.router, path, &drive.auth, &[], 200);
    let groups = read().await;
    assert_eq!(groups.as_object().unwrap().len(), 1);
    let rows = groups["items"].as_array().unwrap();
    let manager = roles::administrator(&mut admin).await;
    assert_eq!(
        groups["items"],
        json!([{"id":manager["id"],"name":"系统管理员"},{"id":rows[1]["id"],"name":"DN7-ID 管理员"}])
    );
    Uuid::parse_str(rows[0]["id"].as_str().unwrap()).unwrap();
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM grants")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(grants, 0);
    for auth in ["", "Bearer example", &forum.auth] {
        let response = protocol(&f.router, path, auth, &[], 401).await;
        assert_eq!(response["error"], "invalid_client");
    }
    let spec = json!({"name":"空组","code":"admin"});
    let old = admin.post("admin/groups", spec.clone(), 200).await;
    for name in ["空组", "改名称"] {
        if name != "空组" {
            admin
                .post("admin/groups", json!({"id":old["id"],"name":name}), 200)
                .await;
        }
        let expected = vec![
            rows[0].clone(),
            rows[1].clone(),
            json!({"id":old["id"],"name":name}),
        ];
        assert_eq!(read().await["items"], json!(expected));
    }
    let old_id = Uuid::parse_str(old["id"].as_str().unwrap()).unwrap();
    for sql in [
        "UPDATE roles SET id=gen_random_uuid() WHERE id=$1",
        "UPDATE roles SET builtin=true WHERE id=$1",
    ] {
        let err = sqlx::query(sql)
            .bind(old_id)
            .execute(&f.state.pool)
            .await
            .unwrap_err();
        assert!(err.as_database_error().unwrap().is_check_violation());
    }
    admin
        .post("admin/groups/delete", json!({"id":old["id"]}), 200)
        .await;
    assert_eq!(read().await, groups);
    let new = admin.post("admin/groups", spec, 200).await;
    assert_ne!(old["id"], new["id"]);
    assert!(
        read().await["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == &json!({"id":new["id"],"name":"空组"}))
    );
    admin
        .post(
            "admin/apps/change",
            json!({"id":drive.id,"action":"pause"}),
            200,
        )
        .await;
    protocol(&f.router, path, &drive.auth, &[], 401).await;
    f.close().await;
}

async fn take_topics(f: &Instance, app: &Site) -> Vec<String> {
    let events = protocol(&f.router, "/oauth/events", &app.auth, &[], 200).await;
    let mut topics = vec![];
    for row in events["items"].as_array().unwrap() {
        assert_eq!(row["data"], json!({}));
        topics.push(row["type"].as_str().unwrap().to_owned());
        protocol(
            &f.router,
            "/oauth/events",
            &app.auth,
            &[("event_id", row["id"].as_str().unwrap())],
            200,
        )
        .await;
    }
    topics.sort();
    topics
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn group_events_ignore_legacy_rules_and_handle_expiration() {
    let (f, mut admin, mut user, open, external) = sites().await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    let one = roles::create(&mut admin, "开发人员").await["id"].clone();
    let two = roles::create(&mut admin, "内测用户").await["id"].clone();
    let mut config = app_config("any");
    config["app_type"] = json!("internal");
    config["service_key"] = config["name"].clone();
    config["groups"] = json!([one, two]);
    config["policy"] = json!("any");
    let any = Site::register(&mut admin, config).await;
    let mut config = app_config("all");
    config["app_type"] = json!("internal");
    config["service_key"] = config["name"].clone();
    config["groups"] = json!([one, two]);
    config["policy"] = json!("all");
    let all = Site::register(&mut admin, config).await;
    sqlx::query(
        "INSERT INTO grants(user_id,client_id) SELECT $1,id FROM clients WHERE login_enabled",
    )
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();
    let group = vec!["groups.changed"];
    for (id, remove) in [
        (&one, false),
        (&two, false),
        (&one, true),
        (&two, true),
        (&one, false),
    ] {
        admin
            .post(
                "admin/groups/member",
                json!({"id":id,"user_id":uid,"remove":remove}),
                200,
            )
            .await;
        assert_eq!(take_topics(&f, &open).await, group);
        assert_eq!(take_topics(&f, &any).await, group);
        assert_eq!(take_topics(&f, &all).await, group);
    }
    let until = chrono::Utc::now() + chrono::Duration::hours(2);
    admin
        .post(
            "admin/groups/member",
            json!({"id":one,"user_id":uid,"expires_at":until}),
            200,
        )
        .await;
    for app in [&open, &any, &all] {
        assert!(take_topics(&f, app).await.is_empty());
    }
    admin
        .post("admin/groups", json!({"id":one,"name":"开发者"}), 200)
        .await;
    for app in [&open, &any, &all] {
        assert_eq!(take_topics(&f, app).await, group);
    }
    // Both roles expire together, leaving internal authentication available.
    sqlx::query("INSERT INTO memberships(role_id,user_id) VALUES($1,$2)")
        .bind(Uuid::parse_str(two.as_str().unwrap()).unwrap())
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    for app in [&open, &any, &all] {
        take_topics(&f, app).await;
    }
    sqlx::query(
        "UPDATE memberships SET expires_at=now()+interval '100 milliseconds' WHERE user_id=$1",
    )
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    for app in [&any, &all] {
        assert!(
            f.state
                .admits(&f.state.client(&app.id).await.unwrap(), uid)
                .await
                .unwrap()
        );
    }
    dn7_id::jobs::clean(&f.state).await.unwrap();
    assert_eq!(take_topics(&f, &open).await, group);
    for app in [&any, &all] {
        assert_eq!(take_topics(&f, app).await, group);
    }
    dn7_id::jobs::clean(&f.state).await.unwrap();
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM outbox WHERE client_id=$1 OR (user_id=$2 AND kind IN ('access.changed','groups.changed') AND state<>'sent')").bind(&external.id).bind(uid).fetch_one(&f.state.pool).await.unwrap(),0);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn group_events_noop_and_revoked_grants_drop_pending_notifications() {
    let (f, mut admin, _, drive, _) = sites().await;
    sqlx::query("INSERT INTO grants(user_id,client_id) VALUES(10001,$1)")
        .bind(&drive.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let gid = roles::administrator(&mut admin).await["id"].clone();
    for remove in [false, true] {
        admin
            .post(
                "admin/groups/member",
                json!({"id":gid,"user_id":10001,"remove":remove}),
                400,
            )
            .await;
    }
    assert!(take_topics(&f, &drive).await.is_empty());
    let other = roles::create(&mut admin, "内测用户").await;
    admin
        .post(
            "admin/groups/member",
            json!({"id":other["id"],"user_id":10001}),
            200,
        )
        .await;
    sqlx::query("UPDATE grants SET revoked_at=now() WHERE client_id=$1")
        .bind(&drive.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert!(take_topics(&f, &drive).await.is_empty());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn group_events_ban_expiry_and_deletion_have_independent_topics() {
    let (f, _, mut user, drive, _) = sites().await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    sqlx::query("INSERT INTO grants(user_id,client_id) VALUES($1,$2)")
        .bind(uid)
        .bind(&drive.id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET banned_until=now()+interval '1 day' WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(take_topics(&f, &drive).await, ["access.changed"]);
    // Rescheduling an active ban doesn't revoke admission a second time.
    sqlx::query("UPDATE users SET banned_until=now()+interval '100 milliseconds' WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert!(take_topics(&f, &drive).await.is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    dn7_id::jobs::clean(&f.state).await.unwrap();
    assert_eq!(take_topics(&f, &drive).await, ["access.changed"]);
    dn7_id::jobs::clean(&f.state).await.unwrap();
    assert!(take_topics(&f, &drive).await.is_empty());
    for value in ["now()", "NULL"] {
        sqlx::query(&format!("UPDATE users SET deleting_at={value} WHERE id=$1"))
            .bind(uid)
            .execute(&f.state.pool)
            .await
            .unwrap();
        assert_eq!(take_topics(&f, &drive).await, ["access.changed"]);
    }
    f.close().await;
}

#[path = "app_debug.rs"]
mod app_debug;
#[path = "browser.rs"]
mod browser;
