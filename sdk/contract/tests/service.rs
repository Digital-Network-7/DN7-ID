//! Transport-level checks against the real router and isolated test databases.
use dn7_id::{Config, State, app};
use dn7_id_sdk as sdk;
use sdk::{Activity, Client, Error, Scope, Screen, Store, Stored, Ui};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::Mutex;
include!("../../../tests/support/local.rs");

struct Memory(Mutex<Option<Stored>>);
impl Store for Memory {
    async fn load(&self, _: &str) -> sdk::Result<Option<Stored>> {
        Ok(self.0.lock().await.clone())
    }
    async fn replace(&self, _: &str, revision: Uuid, next: Option<Stored>) -> sdk::Result<bool> {
        let mut data = self.0.lock().await;
        if data.as_ref().map(Stored::revision) != Some(revision) {
            return Ok(false);
        }
        *data = next;
        Ok(true)
    }
}

#[derive(Default)]
struct Attempts(Mutex<std::collections::HashMap<String, sdk::Pending>>);

impl sdk::LoginStore for Attempts {
    async fn insert(&self, key: &str, pending: sdk::Pending) -> sdk::Result<bool> {
        use std::collections::hash_map::Entry;
        let mut rows = self.0.lock().await;
        if let Entry::Vacant(row) = rows.entry(key.to_owned()) {
            row.insert(pending);
            return Ok(true);
        }
        Ok(false)
    }
    async fn take(&self, key: &str) -> sdk::Result<Option<sdk::Pending>> {
        Ok(self.0.lock().await.remove(key))
    }
}
const END: &str = "https://drive.dn7.cn/logout-done";
fn ticket(url: &str, issuer: &str, path: &str) -> String {
    let token = url
        .strip_prefix(&format!("{issuer}{path}?request="))
        .unwrap();
    assert_eq!(token.len(), 43);
    assert!(
        token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
    );
    token.to_owned()
}

const APP: &str = "https://drive.dn7.cn";
const CALLBACK: &str = "https://drive.dn7.cn/return";
async fn browser(b: &Browser, descriptor: &Value, logout: bool) -> String {
    let path = if logout {
        "/api/v1/auth/direct/logout"
    } else {
        "/api/v1/auth/silent"
    };
    // The browser always loads the hosted release, even with a pinned Rust dependency.
    let browser_version = env!("CARGO_PKG_VERSION");
    assert!(
        include_str!("../../browser/protocol.ts").contains(&format!("version='{browser_version}'"))
    );
    let req = Request::post(path)
        .header("origin", APP)
        .header("user-agent", b.device)
        .header("content-type", "application/json")
        .header(
            "cookie",
            b.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
        .body(Body::from(
            json!({"request":descriptor["request"],"sdk":"dn7-id-browser",
            "protocol":1,"sdk_version":browser_version,"confirmed":logout})
            .to_string(),
        ))
        .unwrap();
    let r = b.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), 200);
    let out: Value = serde_json::from_slice(&to_bytes(r.into_body(), 2048).await.unwrap()).unwrap();
    assert_eq!(out["status"], "complete");
    out["receipt"].as_str().unwrap().to_owned()
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_login_rotation_admission_and_signout() {
    let net = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://localhost:{}", net.local_addr().unwrap().port());
    let f = Instance::configured(|cfg| cfg.issuer = issuer.clone()).await;
    let (mut b, otp) = f.enrolled_system_admin().await;
    let code = otp.generate(chrono::Utc::now().timestamp() as u64 + 30);
    b.post("admin/verify", json!({"password":PASSWORD,"otp":code}), 200)
        .await;
    assert_eq!(b.get("session", 200).await["user"]["id"], 10001);
    let config = b
        .post(
            "admin/apps",
            json!({"app_type":"internal","service_key":"drive","name":"DN7-Drive",
       "home":APP,"callbacks":[CALLBACK],"logout_callbacks":[END],"enabled":true}),
            200,
        )
        .await;
    let client = Client::local(
        &issuer,
        config["id"].as_str().unwrap(),
        config["secret"].as_str().unwrap(),
        CALLBACK,
    )
    .unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    let tokens = Arc::new(AtomicUsize::new(0));
    let token_count = tokens.clone();
    let lose_next = Arc::new(AtomicBool::new(false));
    let lose = lose_next.clone();
    let router = f.router.clone().layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            if req.uri().path() == "/oauth/introspect" {
                count.fetch_add(1, Ordering::SeqCst);
            }
            let hide = if req.uri().path() == "/oauth/token" {
                token_count.fetch_add(1, Ordering::SeqCst);
                lose.swap(false, Ordering::SeqCst)
            } else {
                false
            };
            async move {
                let result = next.run(req).await;
                if hide {
                    assert!(result.status().is_success());
                    axum::response::Response::builder()
                        .status(503)
                        .body(Body::empty())
                        .unwrap()
                } else {
                    result
                }
            }
        },
    ));
    let service = tokio::spawn(async move { axum::serve(net, router).await.unwrap() });
    assert!(!client.groups().await.unwrap().is_empty());

    client.discover().await.unwrap();
    let mut expected = sdk::Preflight::production();
    expected.post_logout_redirect_uri = Some(END);
    expected.webhook = Some("");
    let ready = client.preflight(expected).await.unwrap();
    assert!(ready.is_match());
    assert_eq!(ready.backchannel_logout_uri_matches, None);
    let mut local = sdk::Preflight::debug();
    local.webhook = Some("https://drive.dn7.cn/unregistered");
    let different = client.preflight(local).await.unwrap();
    assert!(
        !different.is_match() && !different.environment_matches && different.redirect_uri_matches
    );
    assert_eq!(different.webhook_matches, Some(false));
    assert_eq!(tokens.load(Ordering::SeqCst), 0);
    let attempts = Attempts::default();
    let origin_key = &[37; 32];
    let other_key = &[18; 32];
    let full = client
        .authorization_ticket(&[], Screen::Login)
        .await
        .unwrap();
    let login_id = ticket(&full.url, &issuer, "/authorize");
    client
        .bind_login(&attempts, origin_key, full.pending)
        .await
        .unwrap();
    let answer = b.post("authorize", json!({"request":login_id}), 200).await;
    assert_eq!(answer["status"], "redirect");
    let callback = url::Url::parse(answer["redirect"].as_str().unwrap()).unwrap();
    let query = callback.query().unwrap();
    assert!(matches!(
        client
            .finish_bound_redirect(&attempts, other_key, query)
            .await,
        Err(Error::InvalidProof)
    ));
    assert!(matches!(
        client
            .finish_bound_redirect(&attempts, origin_key, &format!("{query}&state=x"))
            .await,
        Err(Error::InvalidProof)
    ));
    let (left, right) = tokio::join!(
        client.finish_bound_redirect(&attempts, origin_key, query),
        client.finish_bound_redirect(&attempts, origin_key, query)
    );
    let signed_in = match (left, right) {
        (Ok(s), Err(Error::InvalidProof)) | (Err(Error::InvalidProof), Ok(s)) => s,
        (a, b) => panic!("unexpected redemption results {:?} {:?}", a.err(), b.err()),
    };
    assert_eq!(signed_in.user_id().unwrap(), 10001);
    assert_eq!(tokens.load(Ordering::SeqCst), 1);
    assert!(attempts.0.lock().await.is_empty());
    let mut expired =
        serde_json::to_value(client.authorization(&[], Screen::Login).unwrap().pending).unwrap();
    expired["expires"] = json!(0);
    assert_eq!(
        client
            .bind_login(
                &attempts,
                origin_key,
                serde_json::from_value(expired).unwrap()
            )
            .await,
        Err(Error::InvalidProof)
    );
    let fallback_logout = client.end_session_ticket(&signed_in, END).await.unwrap();
    let signout_id = ticket(&fallback_logout.url, &issuer, "/logout/confirm");
    let preview = b
        .post("logout/confirm", json!({"request":signout_id}), 200)
        .await;
    assert_eq!(preview["status"], "confirm");
    assert_eq!(preview["current"], json!(signed_in.sid()));
    assert!(matches!(
        client
            .end_session_ticket(&signed_in, "https://drive.dn7.cn/other")
            .await,
        Err(Error::InvalidInput)
    ));
    let start = client
        .start_login(Ui::Frame, &[], Screen::Login, true)
        .await
        .unwrap();
    let request = start.descriptor["request"].as_str().unwrap();
    let receipt = browser(&b, &start.descriptor, false).await;
    client
        .bind_login(&attempts, origin_key, start.pending)
        .await
        .unwrap();
    assert!(matches!(
        client
            .finish_bound_login(&attempts, other_key, request, &receipt)
            .await,
        Err(Error::InvalidProof)
    ));
    let session = client
        .finish_bound_login(&attempts, origin_key, request, &receipt)
        .await
        .unwrap();
    assert_eq!(session.user_id().unwrap(), 10001);
    assert!(session.renewable());
    assert!(matches!(
        client
            .finish_bound_login(&attempts, origin_key, request, &receipt)
            .await,
        Err(Error::InvalidProof)
    ));

    let now = chrono::Utc::now().timestamp() as u64;
    let expiring = Stored::expiring(session.clone(), now + 600);
    assert_eq!(expiring.expires_at(), now + 600);
    let mut uncertain = serde_json::to_value(expiring).unwrap();
    uncertain["phase"] = json!("Uncertain");
    uncertain["session"]["refresh_token"] = Value::Null;
    let stale = Memory(Mutex::new(Some(
        serde_json::from_value(uncertain.clone()).unwrap(),
    )));
    let issued = tokens.load(Ordering::SeqCst);
    let remaining = client.managed(&stale, "expired").await.unwrap();
    assert!(!remaining.renewable());
    assert!(
        client
            .introspect(&remaining, Activity::Passive)
            .await
            .is_ok()
    );
    uncertain["session"]["exp"] = json!(now - 1);
    *stale.0.lock().await = Some(serde_json::from_value(uncertain).unwrap());
    assert!(matches!(
        client.managed(&stale, "expired").await,
        Err(Error::Uncertain)
    ));
    assert!(Error::Uncertain.requires_login());
    assert!(!client.cleanup_expired(&stale, "expired").await.unwrap());
    let previous = stale.load("expired").await.unwrap().unwrap().revision();
    *stale.0.lock().await = Some(Stored::expiring(session.clone(), now - 1));
    assert!(!stale.replace("expired", previous, None).await.unwrap());
    assert!(client.cleanup_expired(&stale, "expired").await.unwrap());
    assert!(!client.cleanup_expired(&stale, "expired").await.unwrap());
    *stale.0.lock().await = Some(Stored::expiring(session.clone(), now - 1));
    assert!(matches!(
        client.managed(&stale, "expired").await,
        Err(Error::Inactive)
    ));
    assert!(stale.0.lock().await.is_none());
    assert_eq!(tokens.load(Ordering::SeqCst), issued);

    assert!(client.access(10001).await.unwrap());
    assert!(!session.has(Scope::ProfileWrite));
    let calls = reads.load(Ordering::SeqCst);
    let auth = client.request(&session, Activity::Passive);
    let (a, both) = tokio::join!(auth.identity(), auth.profile());
    let identity = a.unwrap();
    assert!(identity.is_system_admin && identity.in_group(identity.groups[0].id));
    assert_eq!(both.unwrap().id, 10001);
    assert_eq!(reads.load(Ordering::SeqCst) - calls, 1);
    assert_eq!(auth.nickname("New", true).await, Err(Error::AccessDenied));
    let link = auth
        .account_link(sdk::Section::Security, CALLBACK)
        .await
        .unwrap();
    let navigation_state = link.pending.state().to_owned();
    assert_eq!(navigation_state.len(), 43);
    assert!(link.pending.expires_at() > fallback_logout.pending.expires_at());
    assert_eq!(
        link.pending.finish(&navigation_state, "cancelled"),
        Ok(sdk::Outcome::Cancelled)
    );
    assert!(
        link.url
            .starts_with(&format!("{issuer}/account/security?from="))
    );
    assert!(
        client
            .logout_confirmation(&session)
            .await
            .unwrap()
            .starts_with(&issuer)
    );
    // Force only the local renewal deadline. The ID credential remains live.
    let mut data = serde_json::to_value(&session).unwrap();
    data["exp"] = json!(0);
    let store = Memory(Mutex::new(Some(Stored::new(
        serde_json::from_value(data).unwrap(),
    ))));
    b.post("account/profile", json!({"nickname":"Changed"}), 200)
        .await;
    let events = client.events().await.unwrap();
    let profile = events
        .iter()
        .find(|e| e.kind == sdk::EventKind::ProfileUpdated)
        .unwrap();
    client.acknowledge(profile, None).await.unwrap();
    assert!(
        client
            .events()
            .await
            .unwrap()
            .iter()
            .all(|e| e.id != profile.id)
    );
    let first_tag = store.load("a").await.unwrap().unwrap().logout_tag();
    assert!(matches!(
        client
            .suspend_logout(&store, "a", Uuid::new_v4(), false)
            .await,
        Err(Error::SessionChanged)
    ));
    assert!(!store.load("a").await.unwrap().unwrap().pending_logout());
    assert!(matches!(
        client.fallback_logout(&store, "a", first_tag, END).await,
        Err(Error::Conflict)
    ));
    let (one, two) = tokio::join!(client.managed(&store, "a"), client.managed(&store, "a"));
    let refreshed = one.unwrap();
    assert_eq!(refreshed.sid(), two.unwrap().sid());
    assert_eq!(
        store.load("a").await.unwrap().unwrap().logout_tag(),
        first_tag
    );
    assert!(matches!(
        client.introspect(&session, Activity::Passive).await,
        Err(Error::Inactive)
    ));
    let verified = sdk::axum::authorize(&client, &store, "a", Activity::UserAction)
        .await
        .unwrap();
    assert!(verified.0.is_system_admin);
    // Lose a successful token response after ID has committed the rotation.
    // The foreground sign-out overlaps the refresh in the same storage row.
    let extra = client
        .start_login(Ui::Frame, &[], Screen::Login, false)
        .await
        .unwrap();
    let req = extra.descriptor["request"].as_str().unwrap();
    let proof = browser(&b, &extra.descriptor, false).await;
    let second = client
        .finish_login(extra.pending, req, &proof)
        .await
        .unwrap();
    let mut expiring = serde_json::to_value(second).unwrap();
    expiring["exp"] = json!(0);
    let lost = Memory(Mutex::new(Some(Stored::new(
        serde_json::from_value(expiring).unwrap(),
    ))));
    let tag = lost.load("b").await.unwrap().unwrap().logout_tag();
    let before = tokens.load(Ordering::SeqCst);
    lose_next.store(true, Ordering::SeqCst);
    let (renewed, signout) = tokio::join!(biased;
        client.managed(&lost,"b"),
        client.suspend_logout(&lost,"b",tag,false)
    );
    assert!(matches!(renewed, Err(Error::Unavailable)));
    assert!(signout.is_err());
    assert!(lost.load("b").await.unwrap().unwrap().pending_logout());
    for _ in 0..2 {
        assert!(client.suspend_logout(&lost, "b", tag, true).await.is_err());
    }
    assert_eq!(tokens.load(Ordering::SeqCst) - before, 1);
    assert_eq!(b.get("session", 200).await["user"]["id"], 10001);
    // The paused row has no usable refresh token. Fallback must use its
    // existing ID token as a hint without resuming it or spending another token.
    assert!(matches!(
        client
            .fallback_logout(&lost, "b", Uuid::new_v4(), END)
            .await,
        Err(Error::SessionChanged)
    ));
    assert!(matches!(
        client
            .fallback_logout(&lost, "b", tag, "https://drive.dn7.cn/other")
            .await,
        Err(Error::InvalidInput)
    ));
    let older = client.fallback_logout(&lost, "b", tag, END).await.unwrap();
    let hosted = client.fallback_logout(&lost, "b", tag, END).await.unwrap();
    assert_ne!(older.pending.state(), hosted.pending.state());
    let stale_query = format!("state={}", older.pending.state());
    assert_eq!(
        client
            .complete_fallback_logout(&lost, "b", older.pending, &stale_query)
            .await,
        Err(Error::Conflict)
    );
    let hosted_ticket = ticket(&hosted.url, &issuer, "/logout/confirm");
    let prompt = b
        .post("logout/confirm", json!({"request":hosted_ticket}), 200)
        .await;
    assert_eq!(prompt["current"], json!(refreshed.sid()));
    assert_eq!(prompt["status"], "confirm");
    assert!(matches!(
        client.managed(&lost, "b").await,
        Err(Error::Inactive)
    ));
    let raw = serde_json::to_value(&hosted.pending).unwrap();
    assert_eq!(
        client
            .complete_fallback_logout(
                &lost,
                "b",
                serde_json::from_value(raw.clone()).unwrap(),
                "state=invalid"
            )
            .await,
        Err(Error::InvalidProof)
    );
    assert!(hosted.pending.expires_at() > chrono::Utc::now().timestamp() as u64);
    assert_eq!(tokens.load(Ordering::SeqCst) - before, 1);
    // Simulate a user who leaves a page open past the access token lifetime.
    sqlx::query("UPDATE access_tokens SET expires_at=now()-interval '1 second' WHERE client_id=$1")
        .bind(client.client_id())
        .execute(&f.state.pool)
        .await
        .unwrap();
    let mut waiting = serde_json::to_value(&refreshed).unwrap();
    waiting["exp"] = json!(0);
    *store.0.lock().await = Some(Stored::new(serde_json::from_value(waiting).unwrap()));
    let tag = store.load("a").await.unwrap().unwrap().logout_tag();
    // No initial request reached the server. Retry may suspend only the original login.
    assert!(matches!(
        client.suspend_logout(&store, "a", first_tag, true).await,
        Err(Error::SessionChanged)
    ));
    let done = client.suspend_logout(&store, "a", tag, true).await.unwrap();
    assert!(matches!(
        client.managed(&store, "a").await,
        Err(Error::Inactive)
    ));
    let request = done.descriptor["request"].as_str().unwrap();
    let receipt = browser(&b, &done.descriptor, true).await;
    // The application loses the first browser reply. A retry only resolves
    // the original session, even after its credentials are gone.
    let again = client.suspend_logout(&store, "a", tag, true).await.unwrap();
    let another = again.descriptor["request"].as_str().unwrap();
    let second = browser(&b, &again.descriptor, true).await;
    assert!(matches!(
        client
            .complete_logout(&store, "a", done.pending, request, &receipt)
            .await,
        Err(Error::Conflict)
    ));
    let result = client
        .complete_logout(&store, "a", again.pending, another, &second)
        .await
        .unwrap();
    assert_eq!(result, sdk::LogoutReason::AlreadyEnded);
    assert!(store.load("a").await.unwrap().is_none());
    assert!(matches!(
        client.introspect(&refreshed, Activity::Passive).await,
        Err(Error::Inactive)
    ));
    let events = client.events().await.unwrap();
    let event = events
        .iter()
        .find(|e| e.kind == sdk::EventKind::SessionRevoked)
        .unwrap();
    client.acknowledge(event, None).await.unwrap();
    assert!(
        client
            .events()
            .await
            .unwrap()
            .iter()
            .all(|e| e.id != event.id)
    );
    let returned = b
        .post("logout/confirm", json!({"request":hosted_ticket}), 200)
        .await;
    assert_eq!(returned["ended"], false);
    let q = returned["redirect"]
        .as_str()
        .unwrap()
        .strip_prefix(&format!("{END}?"))
        .unwrap();
    assert_eq!(
        client
            .complete_fallback_logout(&lost, "b", hosted.pending, q)
            .await,
        Ok(())
    );
    assert!(lost.load("b").await.unwrap().is_none());
    *lost.0.lock().await = Some(Stored::new(refreshed.clone()));
    assert_eq!(
        client
            .complete_fallback_logout(&lost, "b", serde_json::from_value(raw).unwrap(), q)
            .await,
        Err(Error::Conflict)
    );
    assert!(!lost.load("b").await.unwrap().unwrap().pending_logout());
    let completed = b
        .post("logout/confirm", json!({"request":signout_id}), 200)
        .await;
    assert_eq!(completed["ended"], false);
    let redirect = completed["redirect"].as_str().unwrap();
    let state = redirect.strip_prefix(&format!("{END}?")).unwrap();
    assert_eq!(fallback_logout.pending.verify_query(state), Ok(()));
    service.abort();
    let _ = service.await;
    f.close().await;
}
