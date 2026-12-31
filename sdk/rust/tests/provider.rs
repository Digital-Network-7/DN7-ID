//! Loopback HTTP fixtures for the optional SDK. They never use process credentials.
use dn7_id_sdk::{Client, Error, Screen};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn metadata(origin: &str) -> Value {
    json!({
      "issuer":origin,"authorization_endpoint":format!("{origin}/oauth/authorize"),
      "token_endpoint":format!("{origin}/oauth/token"),"jwks_uri":format!("{origin}/oauth/jwks"),
      "revocation_endpoint":format!("{origin}/oauth/revoke"),"end_session_endpoint":format!("{origin}/logout"),
      "userinfo_endpoint":format!("{origin}/oauth/userinfo"),"introspection_endpoint":format!("{origin}/oauth/introspect"),
      "id_token_signing_alg_values_supported":["RS256"],"response_types_supported":["code"],
      "token_endpoint_auth_methods_supported":["client_secret_basic"],"code_challenge_methods_supported":["S256"],
      "backchannel_logout_supported":true,"backchannel_logout_session_supported":true,
      "grant_types_supported":["authorization_code","refresh_token"],"authorization_response_iss_parameter_supported":true
    })
}
struct Service {
    client: Client,
    reads: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Service {
    fn drop(&mut self) {
        self.task.abort()
    }
}
impl Service {
    async fn start(overrides: Value, status: u16, body: Value) -> Self {
        let net = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", net.local_addr().unwrap());
        let mut doc = metadata(&origin);
        doc.as_object_mut()
            .unwrap()
            .extend(overrides.as_object().unwrap().clone());
        let client = Client::local(
            &origin,
            "example",
            "fixture",
            "https://drive.dn7.cn/callback",
        )
        .unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let (docs, api) = (reads.clone(), calls.clone());
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = net.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut packet = [0; 2048];
                while !buf.windows(4).any(|s| s == b"\r\n\r\n") {
                    let n = stream.read(&mut packet).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&packet[..n]);
                    assert!(buf.len() < 16384);
                }
                let headers = String::from_utf8_lossy(&buf).to_lowercase();
                let (code, payload) =
                    if headers.starts_with("get /.well-known/openid-configuration ") {
                        assert!(!headers.contains("authorization:"));
                        docs.fetch_add(1, Ordering::SeqCst);
                        (200, doc.to_string())
                    } else {
                        api.fetch_add(1, Ordering::SeqCst);
                        (status, body.to_string())
                    };
                let response = format!(
                    "HTTP/1.1 {code} Test\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Self {
            client,
            reads,
            calls,
            task,
        }
    }
}
#[tokio::test]
async fn exchange_distinguishes_explicit_denial_from_expired_grants() {
    for (reason, expected) in [
        ("access_denied", Error::AccessDenied),
        ("", Error::Inactive),
        ("other", Error::Inactive),
    ] {
        let s = Service::start(
            json!({}),
            400,
            json!({"error":"invalid_grant","dn7_reason":reason}),
        )
        .await;
        let flow = s.client.authorization(&[], Screen::Login).unwrap();
        let callback = format!(
            "state={}&iss={}&code={}",
            flow.pending.state(),
            s.client.issuer(),
            "a".repeat(43)
        );
        assert_eq!(
            s.client
                .finish_redirect(flow.pending, &callback)
                .await
                .err(),
            Some(expected)
        );
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        assert_eq!(expected.requires_login(), expected == Error::Inactive);
    }
}
#[tokio::test]
async fn cached_discovery_is_coalesced_and_never_substitutes_metadata_urls() {
    let s = Service::start(json!({}), 200, json!({"items":[]})).await;
    let (a, b, c) = tokio::join!(s.client.groups(), s.client.groups(), s.client.groups());
    for result in [a, b, c] {
        assert!(result.unwrap().is_empty())
    }
    assert_eq!(s.reads.load(Ordering::SeqCst), 1);
    assert_eq!(s.calls.load(Ordering::SeqCst), 3);
}
#[tokio::test]
async fn malformed_or_unpinned_discovery_blocks_calls_before_credentials_are_sent() {
    for invalid in [
        json!({"issuer":"https://id.invalid"}),
        json!({"token_endpoint":"https://id.invalid/oauth/token"}),
        json!({"jwks_uri":null}),
        json!({"backchannel_logout_supported":false}),
        json!({"code_challenge_methods_supported":["plain"]}),
        json!({"response_types_supported":[]}),
        json!({"id_token_signing_alg_values_supported":["RS512"]}),
        json!({"token_endpoint_auth_methods_supported":["client_secret_post"]}),
    ] {
        let s = Service::start(invalid, 200, json!({"items":[]})).await;
        for _ in 0..2 {
            assert_eq!(s.client.groups().await.err(), Some(Error::Unavailable));
        }
        assert_eq!(s.reads.load(Ordering::SeqCst), 1);
        assert_eq!(s.calls.load(Ordering::SeqCst), 0);
    }
}
