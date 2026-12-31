use super::*;
use std::net::IpAddr;
#[test]
fn canonical_network_and_verified_peer() {
    let parse = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(network_of(parse("2001:db8:1:2::a")), "2001:db8:1:2::/64");
    assert_eq!(network_of(parse("::ffff:192.0.2.1")), "192.0.2.1");
    let proxy = parse("10.0.1.2");
    let mut headers = HeaderMap::new();
    headers.insert("x-real-ip", HeaderValue::from_static("192.0.2.1"));
    headers.insert("x-forwarded-for", HeaderValue::from_static("192.0.2.1"));
    assert_eq!(
        source(Some(proxy), Some(proxy), &headers).unwrap(),
        Some(parse("192.0.2.1"))
    );
    assert_eq!(source(Some(proxy), None, &headers).unwrap(), Some(proxy));
    headers.remove("x-forwarded-for");
    assert!(source(Some(proxy), Some(proxy), &headers).is_err());
}
#[tokio::test]
async fn password_queue_is_bounded_and_reserves_account_capacity() {
    let pool = PasswordPool::new();
    let _a = pool.reserve(Some("a")).await.unwrap();
    let _b = pool.reserve(Some("a")).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(15), pool.reserve(Some("a")))
            .await
            .is_err()
    );
    let _c = pool.reserve(Some("c")).await.unwrap();
    let _d = pool.reserve(None).await.unwrap();
    assert_eq!(pool.work.available_permits(), 0);
}
#[test]
fn watch_window_has_a_fixed_lifetime() {
    assert!(fresh_watch(100, 101));
    assert!(!fresh_watch(100, 43300));
    assert!(!fresh_watch(101, 100));
}
