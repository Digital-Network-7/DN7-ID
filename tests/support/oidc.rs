use super::*;
use axum::response::Response;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use sha2::{Digest, Sha256};
use url::Url;

const CALLBACK: &str = "https://one.example.org/return";
const END: &str = "https://one.example.org/after?tab=account";

struct RelyingParty {
    id: String,
    auth: String,
    verifier: String,
}

impl RelyingParty {
    async fn register(system_admin: &mut Browser) -> Self {
        let a = system_admin
            .post(
                "admin/apps",
                json!({"app_type":"internal","product":"测试","name":"One","policy":"open","enabled":true,
            "home":"https://one.example.org/","callbacks":[CALLBACK],"logout_callbacks":[END],
            "backchannel_logout_uri":"https://one.example.org/events/logout"}),
                200,
            )
            .await;
        let id = a["id"].as_str().unwrap().to_owned();
        let encoded_id = id.replacen('_', "%5F", 1);
        let basic = STANDARD.encode(format!("{}:{}", encoded_id, a["secret"].as_str().unwrap()));
        Self {
            id,
            auth: format!("Basic {basic}"),
            verifier: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        }
    }

    async fn authorize(&self, b: &Browser, post: bool, options: &[(&str, &str)]) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()));
        let mut fields = vec![
            ("client_id", self.id.as_str()),
            ("redirect_uri", CALLBACK),
            ("response_type", "code"),
            ("state", "one-state"),
            ("scope", "openid profile"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        for &(name, value) in options {
            fields.retain(|(n, _)| *n != name);
            fields.push((name, value));
        }
        let response = navigate(b, "/oauth/authorize", post, &fields).await;
        assert!(response.status().is_redirection());
        response.headers()["location"].to_str().unwrap().to_owned()
    }

    async fn exchange(&self, f: &Instance, code: &str, expected: u16) -> Value {
        protocol(
            &f.router,
            "/oauth/token",
            &self.auth,
            &[
                ("code", code),
                ("grant_type", "authorization_code"),
                ("code_verifier", &self.verifier),
                ("redirect_uri", CALLBACK),
            ],
            expected,
        )
        .await
    }

    async fn active(&self, f: &Instance, tokens: &Value) -> bool {
        protocol(
            &f.router,
            "/oauth/introspect",
            &self.auth,
            &[("token", tokens["access_token"].as_str().unwrap())],
            200,
        )
        .await["active"]
            == true
    }
}

pub(super) fn param(target: &str, name: &str) -> String {
    Url::parse(ORIGIN)
        .unwrap()
        .join(target)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_else(|| panic!("missing {name}"))
}

pub(super) async fn navigate(
    b: &Browser,
    path: &str,
    post: bool,
    params: &[(&str, &str)],
) -> Response {
    let encoded = serde_urlencoded::to_string(params).unwrap();
    let cookie = b
        .cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let (req, body) = if post {
        (
            Request::post(path).header("content-type", "application/x-www-form-urlencoded"),
            Body::from(encoded),
        )
    } else {
        (Request::get(format!("{path}?{encoded}")), Body::empty())
    };
    b.router
        .clone()
        .oneshot(req.header("cookie", cookie).body(body).unwrap())
        .await
        .unwrap()
}

async fn setup() -> (Instance, Browser, RelyingParty) {
    let f = Instance::start().await;
    let mut system_admin = f.system_admin().await;
    let rp = RelyingParty::register(&mut system_admin).await;
    let mut person = f.browser();
    person
        .post("auth/register", registration("CloudLake"), 200)
        .await;
    (f, person, rp)
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn standard_errors_and_form_requests() {
    let (f, b, rp) = setup().await;
    for (name, val, error) in [
        ("response_type", "token", "unsupported_response_type"),
        ("response_mode", "fragment", "invalid_request"),
        ("prompt", "none consent", "invalid_request"),
        ("code_challenge", "", "invalid_request"),
        ("request", "unused", "request_not_supported"),
        (
            "request_uri",
            "https://one.example.org/object",
            "request_uri_not_supported",
        ),
        ("max_age", "-1", "invalid_request"),
        ("scope", "openid unknown", "invalid_scope"),
    ] {
        let redirect = rp.authorize(&b, true, &[(name, val)]).await;
        assert_eq!(param(&redirect, "error"), error);
        assert_eq!(param(&redirect, "state"), "one-state");
        assert_eq!(param(&redirect, "iss"), ORIGIN);
    }
    let r = navigate(
        &b,
        "/oauth/authorize",
        false,
        &[
            ("client_id", &rp.id),
            ("redirect_uri", "https://one.example.org/other"),
        ],
    )
    .await;
    assert_eq!(r.status(), 400);
    assert!(!r.headers().contains_key("location"));
    let token = protocol(
        &f.router,
        "/oauth/token",
        &rp.auth,
        &[("grant_type", "unsupported")],
        400,
    )
    .await;
    assert_eq!(token["error"], "unsupported_grant_type");
    assert!(token["error_description"].is_string());
    let r = navigate(
        &b,
        "/oauth/token",
        true,
        &[("grant_type", "authorization_code")],
    )
    .await;
    assert_eq!(r.status(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic ")
    );
    let r = navigate(&b, "/oauth/userinfo", false, &[]).await;
    assert_eq!(r.status(), 401);
    assert_eq!(r.headers()["www-authenticate"], "Bearer realm=\"dn7\"");
    let silent = rp
        .authorize(&b, false, &[("prompt", "none"), ("max_age", "0")])
        .await;
    assert_eq!(param(&silent, "error"), "login_required");
    let unapproved = rp
        .authorize(
            &b,
            false,
            &[("prompt", "none"), ("scope", "openid registered")],
        )
        .await;
    assert!(!param(&unapproved, "code").is_empty());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_reauthentication_preserves_the_session_deadline() {
    let (f, mut b, rp) = setup().await;
    let me = b.get("session", 200).await["user"].clone();
    let deadline = "SELECT expires_at FROM sessions WHERE ref=$1";
    let sid = Uuid::parse_str(me["current"].as_str().unwrap()).unwrap();
    let before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(deadline)
        .bind(sid)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    let req = rp
        .authorize(
            &b,
            true,
            &[
                ("prompt", "select_account login consent"),
                ("max_age", "0"),
                ("scope", "openid registered email profile.write"),
            ],
        )
        .await;
    let ticket = param(&req, "request");
    let ask = b.post("authorize", json!({"request":ticket}), 200).await;
    assert_eq!(ask["status"], "select_account");
    let mut fields = json!({"request":ticket,"selected":true,"current":me["current"]});
    assert_eq!(
        b.post("authorize", fields.clone(), 200).await["status"],
        "reauth"
    );
    fields["verification"] = json!({"password":PASSWORD});
    let callback = b.post("authorize", fields, 200).await;
    let code = param(callback["redirect"].as_str().unwrap(), "code");
    let tokens = rp.exchange(&f, &code, 200).await;
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(
                tokens["id_token"]
                    .as_str()
                    .unwrap()
                    .split('.')
                    .nth(1)
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(claims["auth_time"].is_i64());
    assert_eq!(claims["sid"], me["current"]);
    let after: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(deadline)
        .bind(sid)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(before, after);
    let permissions = b.get("account/grants", 200).await;
    assert_eq!(permissions["items"][0]["app_type"], "internal");
    for scope in ["email", "registered", "profile.write"] {
        assert!(
            permissions["items"][0]["approved"]
                .as_array()
                .unwrap()
                .contains(&json!(scope))
        );
    }
    let silent = rp
        .authorize(
            &b,
            false,
            &[
                ("prompt", "none"),
                ("scope", "openid registered email profile.write"),
            ],
        )
        .await;
    assert!(!param(&silent, "code").is_empty());
    b.post(
        "account/revoke",
        json!({"client_id":rp.id,"scope":"registered"}),
        403,
    )
    .await;
    let info = protocol(
        &f.router,
        "/oauth/userinfo",
        &format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
        &[],
        200,
    )
    .await;
    assert!(info["registered_at"].is_string());
    assert!(info["email"].is_null());
    assert!(rp.active(&f, &tokens).await);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_logout_requires_confirmation_and_does_not_pause_sso() {
    let (f, mut b, rp) = setup().await;
    let silent = [("prompt", "none")];
    let auth = rp.authorize(&b, false, &silent).await;
    let tokens = rp.exchange(&f, &param(&auth, "code"), 200).await;
    let r = f
        .router
        .clone()
        .oneshot(
            Request::post("/api/v1/app/logout")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
                )
                .body(Body::from(json!({"confirmed":true}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let pending: Value =
        serde_json::from_slice(&to_bytes(r.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(pending["status"], "confirm");
    assert!(rp.active(&f, &tokens).await);
    let auto = rp.authorize(&b, false, &silent).await;
    assert!(!param(&auto, "code").is_empty());
    let ticket = param(pending["url"].as_str().unwrap(), "request");
    b.post("auth/logout", json!({}), 200).await;
    assert!(!rp.active(&f, &tokens).await);
    b.post(
        "auth/login",
        json!({"login":"CloudLake","password":PASSWORD}),
        200,
    )
    .await;
    let previous = b
        .post("logout/confirm", json!({"request":ticket}), 200)
        .await;
    assert_eq!(previous["ended"], false);
    assert!(b.get("session", 200).await["user"].is_object());
    assert!(!param(&rp.authorize(&b, false, &silent).await, "code").is_empty());
    let req = rp.authorize(&b, false, &[("dn7_action", "login")]).await;
    let ok = b
        .post("authorize", json!({"request":param(&req,"request")}), 200)
        .await;
    assert_eq!(ok["status"], "redirect");
    assert!(!param(&rp.authorize(&b, false, &silent).await, "code").is_empty());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn only_the_consumed_grant_family_is_retired() {
    let (f, b, rp) = setup().await;
    let first = param(
        &rp.authorize(&b, false, &[("prompt", "none")]).await,
        "code",
    );
    let second = param(
        &rp.authorize(&b, false, &[("prompt", "none")]).await,
        "code",
    );
    let a = rp.exchange(&f, &first, 200).await;
    let b = rp.exchange(&f, &second, 200).await;
    assert_eq!(rp.exchange(&f, &first, 400).await["error"], "invalid_grant");
    assert!(!rp.active(&f, &a).await);
    assert!(rp.active(&f, &b).await);
    let args = [
        ("grant_type", "refresh_token"),
        ("refresh_token", b["refresh_token"].as_str().unwrap()),
    ];
    let renewed = protocol(&f.router, "/oauth/token", &rp.auth, &args, 200).await;
    assert!(rp.active(&f, &renewed).await);
    assert_eq!(
        protocol(&f.router, "/oauth/token", &rp.auth, &args, 400).await["error"],
        "invalid_grant"
    );
    assert!(!rp.active(&f, &renewed).await);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn issuer_confirmation_validates_hint_and_queues_logout() {
    let (f, mut b, rp) = setup().await;
    let code = param(
        &rp.authorize(&b, false, &[("prompt", "none")]).await,
        "code",
    );
    let tokens = rp.exchange(&f, &code, 200).await;
    let wrong = navigate(
        &b,
        "/logout",
        false,
        &[
            ("client_id", &rp.id),
            ("post_logout_redirect_uri", CALLBACK),
        ],
    )
    .await;
    assert_eq!(wrong.status(), 400);
    assert!(!wrong.headers().contains_key("location"));
    let start = navigate(
        &b,
        "/logout",
        true,
        &[
            ("id_token_hint", tokens["id_token"].as_str().unwrap()),
            ("post_logout_redirect_uri", END),
            ("state", "desk + next"),
        ],
    )
    .await;
    assert_eq!(start.status(), 303);
    let ticket = param(start.headers()["location"].to_str().unwrap(), "request");
    let preview = b
        .post("logout/confirm", json!({"request":ticket}), 200)
        .await;
    assert_eq!(preview["status"], "confirm");
    assert!(rp.active(&f, &tokens).await);
    let done = b
        .post(
            "logout/confirm",
            json!({"request":ticket,"current":preview["current"],"confirmed":true}),
            200,
        )
        .await;
    assert_eq!(
        param(done["redirect"].as_str().unwrap(), "state"),
        "desk + next"
    );
    assert!(!rp.active(&f, &tokens).await);
    let events:Vec<(String,String)>=sqlx::query_as("SELECT kind,payload FROM outbox WHERE kind='oidc.logout' AND client_id=$1 AND state='queued'")
        .bind(&rp.id).fetch_all(&f.state.pool).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&events[0].1).unwrap()["sid"],
        preview["current"]
    );
    f.close().await;
}

pub(super) async fn active_grant_for_backup(f: &Instance, system_admin: &mut Browser) {
    let rp = RelyingParty::register(system_admin).await;
    let code = param(
        &rp.authorize(system_admin, false, &[("prompt", "none")])
            .await,
        "code",
    );
    let auth = rp.exchange(f, &code, 200).await;
    let args = [
        ("grant_type", "refresh_token"),
        ("refresh_token", auth["refresh_token"].as_str().unwrap()),
    ];
    let renewed = protocol(&f.router, "/oauth/token", &rp.auth, &args, 200).await;
    assert!(rp.active(f, &renewed).await);
    let tracked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM app_sessions a
         JOIN access_tokens t ON (t.sid,t.client_id)=(a.sid,a.client_id)
         JOIN consumed_refresh r ON r.family=t.family WHERE a.client_id=$1)",
    )
    .bind(&rp.id)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert!(tracked);
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn online_authorization_old_logout_hint_preserves_a_new_login() {
    let (f, mut b, rp) = setup().await;
    let me = b.get("session", 200).await["user"].clone();
    let original = rp.authorize(&b, false, &[("prompt", "none")]).await;
    let tokens = rp.exchange(&f, &param(&original, "code"), 200).await;
    b.post("auth/logout", json!({}), 200).await;
    let next = b
        .post(
            "auth/login",
            json!({"login":"CloudLake","password":PASSWORD}),
            200,
        )
        .await;
    // After a local restart there can be a database row without the
    // matching online state. Such a row cannot authenticate a browser.
    sqlx::query("INSERT INTO sessions(sid,ref,user_id,device,remembered,ip,os,browser,expires_at)
        VALUES('obsolete-fixture',$1,$2,'desktop_web',false,'127.0.0.1','test','test',now()+interval '1 hour')")
        .bind(uuid::Uuid::parse_str(me["current"].as_str().unwrap()).unwrap()).bind(me["id"].as_i64().unwrap())
        .execute(&f.state.pool).await.unwrap();
    let old = navigate(
        &b,
        "/logout",
        true,
        &[
            ("id_token_hint", tokens["id_token"].as_str().unwrap()),
            ("post_logout_redirect_uri", END),
            ("state", "keep-session"),
        ],
    )
    .await;
    let ticket = param(old.headers()["location"].to_str().unwrap(), "request");
    let done = b
        .post("logout/confirm", json!({"request":ticket}), 200)
        .await;
    assert_eq!(done["ended"], false);
    assert_eq!(
        param(done["redirect"].as_str().unwrap(), "state"),
        "keep-session"
    );
    assert_eq!(
        b.get("session", 200).await["user"]["current"],
        next["user"]["current"]
    );
    f.close().await;
}
