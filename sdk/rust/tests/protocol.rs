use dn7_id_sdk::{Client, Error, EventKind, Group, Scope, Screen, Webhook};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use uuid::Uuid;

#[test]
fn pkce_and_state_are_fresh_and_private() {
    let client = Client::new("internal", "test-secret", "https://drive.dn7.cn/cb").unwrap();
    let a = client
        .authorization(&[Scope::Email], Screen::Login)
        .unwrap();
    let b = client.authorization(&[], Screen::Signup).unwrap();
    let query = |url: &str| {
        Url::parse(url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect::<std::collections::HashMap<_, _>>()
    };
    let first = query(&a.url);
    let second = query(&b.url);
    assert_eq!(first["code_challenge_method"], "S256");
    assert_eq!(first["code_challenge"].len(), 43);
    assert!(first["scope"].contains("email"));
    assert_eq!(second["screen_hint"], "signup");
    for key in ["state", "nonce", "code_challenge"] {
        assert_ne!(first[key], second[key]);
    }
    assert!(!a.url.contains("test-secret") && !first.contains_key("code_verifier"));
    assert!(Client::new("app", "secret", "javascript:foo").is_err());
    assert!(
        Client::local(
            "https://other.invalid",
            "app",
            "secret",
            "https://drive.dn7.cn/cb"
        )
        .is_err()
    );
}

#[test]
fn groups_use_uuid_and_never_names_for_equality() {
    let id = Uuid::new_v4();
    let group: Group =
        serde_json::from_value(serde_json::json!({"id":id,"name":"New name"})).unwrap();
    assert_eq!(group.id, id);
    assert!(serde_json::from_str::<Group>(r#"{"name":"admin"}"#).is_err());
}

#[test]
fn webhook_verifies_exact_bytes_and_rejects_stale_delivery() {
    let key = "test webhook key for isolated SDK unit tests";
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let raw = serde_json::to_vec(&serde_json::json!({"id":Uuid::new_v4(),"user_id":10001,
        "at":"2027-01-01T00:00:00Z","type":"groups.changed","data":{}}))
    .unwrap();
    let sign = |t: &str| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(t.as_bytes());
        mac.update(b".");
        mac.update(&raw);
        hex::encode(mac.finalize().into_bytes())
    };
    let hook = Webhook::new(key).unwrap();
    let res = hook.verify(&time, &sign(&time), &raw).unwrap();
    assert_eq!(res.kind, EventKind::GroupsChanged);
    let mut other = raw.clone();
    other.push(b' ');
    assert!(matches!(
        hook.verify(&time, &sign(&time), &other),
        Err(Error::InvalidProof)
    ));
    assert!(matches!(
        hook.verify("1", &sign("1"), &raw),
        Err(Error::InvalidProof)
    ));
}

#[tokio::test]
async fn rejects_unbound_callbacks_and_logout_tokens_before_the_network() {
    let c = Client::local("http://localhost:1", "a", "test", "https://drive.dn7.cn/cb").unwrap();
    let begin = c.authorization(&[], Screen::Login).unwrap();
    let bad = format!(
        "state={}&iss=https%3A%2F%2Fid.dn7.cn&code={}",
        begin.pending.state(),
        "a".repeat(43)
    );
    assert!(matches!(
        c.finish_redirect(begin.pending, &bad).await,
        Err(Error::InvalidProof)
    ));
    let second = c.authorization(&[], Screen::Login).unwrap();
    assert!(matches!(
        c.finish_redirect(second.pending, "state=first&state=second")
            .await,
        Err(Error::InvalidProof)
    ));
    assert!(matches!(
        c.verify_logout("unrecognized").await,
        Err(Error::InvalidProof)
    ));
}

#[tokio::test]
async fn missing_a_service_response_never_counts_as_valid_or_clears_local_auth() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let net = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", net.local_addr().unwrap());
    let serve = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut tcp, _) = net.accept().await.unwrap();
            let mut buffer = [0; 4096];
            let bytes = tcp.read(&mut buffer).await.unwrap();
            let headers = std::str::from_utf8(&buffer[..bytes])
                .unwrap()
                .to_ascii_lowercase();
            assert!(headers.starts_with("get /.well-known/openid-configuration "));
            assert!(!headers.contains("authorization:"));
            assert!(headers.contains("x-dn7-sdk: rust/"));
            tcp.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        }
    });
    let c = Client::local(&issuer, "a", "test", "https://drive.dn7.cn/cb").unwrap();
    assert!(matches!(c.groups().await, Err(Error::Unavailable)));
    assert!(!Error::Unavailable.requires_login());
    serve.await.unwrap()
}
#[test]
fn ambiguous_refresh_requires_a_new_login_and_access_denial_does_not() {
    assert!(Error::Uncertain.requires_login());
    assert!(!Error::AccessDenied.requires_login());
    #[cfg(feature = "axum")]
    for (error, code) in [
        (Error::AccessDenied, 403),
        (Error::Uncertain, 401),
        (Error::Inactive, 401),
        (Error::Unavailable, 503),
    ] {
        assert_eq!(dn7_id_sdk::axum::status(error).as_u16(), code);
    }
}

#[test]
fn logout_redirect_is_single_state_bound() {
    let c = Client::new("one", "test", "https://drive.dn7.cn/cb").unwrap();
    let navigation = c.end_session("https://drive.dn7.cn/end").unwrap();
    let target = Url::parse(&navigation.url).unwrap();
    let query = target
        .query_pairs()
        .into_owned()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(target.path(), "/logout");
    assert!(!query.contains_key("id_token_hint"));
    assert_eq!(navigation.pending.state(), query["state"]);
    assert!(navigation.pending.expires_at() > 0);
    let mut value = serde_json::to_value(&navigation.pending).unwrap();
    value["expires"] = serde_json::json!(0);
    let expired: dn7_id_sdk::LogoutState = serde_json::from_value(value).unwrap();
    assert_eq!(expired.verify(&query["state"]), Err(Error::InvalidProof));
    assert_eq!(navigation.pending.verify(&query["state"]), Ok(()));
    assert_eq!(
        c.end_session("https://drive.dn7.cn/end")
            .unwrap()
            .pending
            .verify("wrong"),
        Err(Error::InvalidProof)
    );
}
