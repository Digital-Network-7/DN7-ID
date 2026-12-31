use super::*;
use std::net::IpAddr;
#[test]
fn canonical_network_and_verified_peer() {
    let parse = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(network_of(parse("2001:db8:1:2::a")), "2001:db8:1:2::/64");
    assert_eq!(network_of(parse("::ffff:192.0.2.1")), "192.0.2.1");
    assert_eq!(
        protection::ipv6_parent("2001:db8:1:2::/64").as_deref(),
        Some("2001:db8:1::/48")
    );
    assert_eq!(protection::ipv6_parent("::ffff:192.0.2.1"), None);
    assert_eq!(protection::ipv6_parent("local"), None);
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
async fn password_slots_are_shared_across_ipv6_children() {
    let pool = PasswordPool::new();
    let _first = pool.reserve(Some("2001:db8:1:1::/64")).await.unwrap();
    let _second = pool.reserve(Some("2001:db8:1:2::/64")).await.unwrap();
    let third = pool.reserve(Some("2001:db8:1:3::/64"));
    let fourth = pool.reserve(Some("2001:db8:1:4::/64"));
    tokio::pin!(third, fourth);
    tokio::select! {
        biased;
        _ = &mut third => panic!("third request must wait for the shared /48"),
        _ = &mut fourth => panic!("fourth request must wait for the shared /48"),
        fifth = pool.reserve(Some("2001:db8:1:5::/64")) => {
            assert_eq!(fifth.err().unwrap().0, StatusCode::TOO_MANY_REQUESTS);
        }
        _ = tokio::time::sleep(Duration::from_millis(50)) => panic!("queue limit was not enforced"),
    }
    let _other = pool.reserve(Some("2001:db8:2:1::/64")).await.unwrap();
    let _account = pool.reserve(None).await.unwrap();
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
