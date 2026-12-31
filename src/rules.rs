//! Shared invariants. Times are in seconds, IDs are signed 64-bit in PostgreSQL.
pub fn valid_username(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    (3..=20).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !n.bytes().all(|c| c.is_ascii_digit())
        && !n.starts_with("dn7")
        && !matches!(
            n.as_str(),
            "admin"
                | "system_admin"
                | "systemadmin"
                | "administrator"
                | "administrators"
                | "superadmin"
                | "superuser"
                | "root"
                | "system"
                | "support"
                | "help"
                | "security"
                | "official"
                | "staff"
                | "service"
                | "moderator"
                | "webmaster"
                | "owner"
                | "account"
                | "accounts"
                | "login"
                | "register"
                | "api"
                | "oauth"
                | "oauth2"
                | "postmaster"
                | "noreply"
                | "abuse"
                | "digitalnetwork7"
                | "deleted"
                | "null"
                | "undefined"
        )
}

pub fn id_range(count: i64) -> (i64, i64) {
    match count {
        0 => (10001, 10001),
        1..=9999 => (10100, 99999),
        _ => (100001, 9999999999),
    }
}

pub fn admit(policy: &str, required: i64, matched: i64) -> bool {
    match policy {
        "open" => true,
        "any" => required > 0 && matched > 0,
        "all" => required > 0 && matched == required,
        _ => false,
    }
}

pub fn remaining(remember: bool, age: i64, idle: i64) -> i64 {
    let (absolute_limit, idle_limit) = if remember {
        (30 * 86400, 7 * 86400)
    } else {
        (12 * 3600, 30 * 60)
    };
    (absolute_limit - age.max(0))
        .min(idle_limit - idle.max(0))
        .max(0)
}

pub fn device(ua: &str) -> &'static str {
    let s = ua.to_ascii_lowercase();
    if s.contains("ipad")
        || s.contains("tablet")
        || s.contains("android") && !s.contains("mobile")
        || s.contains("macintosh") && s.contains("mobile")
    {
        "tablet_web"
    } else if s.contains("mobile") || s.contains("iphone") || s.contains("ipod") {
        "phone_web"
    } else {
        "desktop_web"
    }
}

pub fn valid_callback(uri: &str, local: bool) -> bool {
    let Ok(u) = url::Url::parse(uri) else {
        return false;
    };
    uri.len() <= 2048
        && !uri.contains(['\\', '*'])
        && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
        && u.has_host()
        && u.username().is_empty()
        && u.password().is_none()
        && u.fragment().is_none()
        && (u.scheme() == "https"
            || local
                && u.scheme() == "http"
                && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
}
