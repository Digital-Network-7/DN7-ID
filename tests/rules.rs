use dn7_id::rules::*;

#[test]
fn username_preserves_case_but_reserves_numbers_and_official_names() {
    for n in [
        "a_",
        "0001",
        "root",
        "AdMiN",
        "System_Admin",
        "systemadmin",
        "DN7",
        "official",
        "123456789123456789012",
        "a.b",
    ] {
        assert!(!valid_username(n), "{n}");
    }
    for n in ["Alice_B", "a01", "Z1234567890123456789"] {
        assert!(valid_username(n));
    }
}

#[test]
fn registration_pool_follows_cumulative_count() {
    assert_eq!(id_range(0), (10001, 10001));
    assert_eq!(id_range(1), (10100, 99999));
    assert_eq!(id_range(9999), (10100, 99999));
    assert_eq!(id_range(10000), (100001, 9999999999));
}

#[test]
fn group_policy_handles_an_empty_set_and_expired_groups() {
    assert!(admit("open", 0, 0));
    assert!(!admit("all", 0, 0));
    assert!(!admit("any", 0, 0));
    assert!(admit("any", 2, 1));
    assert!(!admit("all", 2, 1));
    assert!(admit("all", 2, 2));
    assert!(!admit("closed", 1, 1));
}

#[test]
fn idle_time_never_extends_absolute_lifetime() {
    assert_eq!(remaining(false, 43000, 100), 200);
    assert_eq!(remaining(false, 1800, 1800), 0);
    assert_eq!(remaining(true, 86400, 3600), 601200);
    assert_eq!(remaining(true, 2592000, 0), 0);
}

#[test]
fn user_agents_map_to_device_labels() {
    assert_eq!(device("Mozilla Android Mobile"), "phone_web");
    assert_eq!(device("Mozilla iPad Safari"), "tablet_web");
    assert_eq!(device("Mozilla Android Tablet"), "tablet_web");
    assert_eq!(device("Mozilla Mac Chrome"), "desktop_web");
    assert_eq!(device("unknown"), "desktop_web");
}

#[test]
fn approved_redirects_are_exact_and_use_tls_outside_local_development() {
    assert!(valid_callback("https://example.com/auth/cb", false));
    assert!(!valid_callback("https://example.com/auth/cb#end", false));
    assert!(!valid_callback("http://localhost:8090/cb", false));
    assert!(valid_callback("http://localhost:8090/cb", true));
}
