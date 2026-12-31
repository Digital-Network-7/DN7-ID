//! No network delivery. Read only messages produced inside this isolated test.
use crate::{Config, State, app, config::Mail};
#[path = "locale/tests.rs"]
mod locale;
include!("../tests/support/local.rs");
async fn pending(s: &State, uid: i64, receiver: &str, subject: &str) -> String {
    let items = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id,payload FROM outbox WHERE coalesce(user_id,0)=$1 AND kind='mail' ORDER BY created_at DESC",
    )
    .bind(uid)
    .fetch_all(&s.pool)
    .await
    .unwrap();
    for (id, envelope) in items {
        assert!(!envelope.contains(receiver));
        let bytes = s.open(&format!("mail:{id}"), &envelope).unwrap();
        let item: Value = serde_json::from_slice(&bytes).unwrap();
        if item["to"] == receiver && item["subject"] == subject {
            return item["body"].as_str().unwrap().to_owned();
        }
    }
    panic!("expected a pending notification")
}
fn digits(text: &str) -> &str {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|s| s.len() == 6)
        .unwrap()
}

async fn mailbox() -> Instance {
    Instance::configured(|cfg| {
        cfg.smtp = Some(Mail {
            host: "localhost".into(),
            port: 465,
            user: "test".into(),
            password: Uuid::new_v4().to_string(),
            from: "tests@example.invalid".into(),
        });
    })
    .await
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn forgot_uses_one_budget_per_account_without_disclosing_the_limit() {
    use redis::AsyncCommands;
    let f = mailbox().await;
    let (mut b, _) = f.enrolled_system_admin().await;
    let email = "recovery@example.invalid";
    sqlx::query("UPDATE users SET email=$1 WHERE id=10001")
        .bind(email)
        .execute(&f.state.pool)
        .await
        .unwrap();
    b.post("auth/logout", json!({}), 200).await;
    for login in [
        "AdminDemo",
        email,
        "010001",
        "adminDEMO",
        "10001",
        "unknown",
        "unknown",
        "unknown",
        "unknown",
        "unknown",
    ] {
        assert_eq!(
            b.post("auth/forgot", json!({"login": login}), 200).await,
            json!({"ok":true,"mail":true})
        );
    }
    let sent: i64 =
        sqlx::query_scalar("SELECT count(*) FROM outbox WHERE user_id=10001 AND kind='mail'")
            .fetch_one(&f.state.pool)
            .await
            .unwrap();
    assert_eq!(sent, 4);
    for subject in ["user:10001", "unknown:unknown"] {
        let key = f.state.key("forgot-login", subject);
        assert_eq!(f.state.redis.clone().get::<_, i64>(key).await.unwrap(), 5);
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn quota_transactions_charge_only_accepted_requests_including_priority_boundaries() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let s = &f.state;
    let mut db = s.redis.clone();
    let mut plain = HeaderMap::new();
    plain.insert("x-dn7-network", HeaderValue::from_static("192.0.2.9"));
    let total = s.key("authz-total", "all");
    let local = s.key("authz", "192.0.2.9");
    let parent = s.key("authz", "192.0.2.0/24");
    let purpose = s.key("authz-purpose", "authorize");
    db.set_ex::<_, _, ()>(&local, 143, 60).await.unwrap();
    let (a, b, c) = tokio::join!(
        s.authz_budget(&plain),
        s.authz_budget(&plain),
        s.authz_budget(&plain)
    );
    assert_eq!([a, b, c].into_iter().filter(|r| r.is_ok()).count(), 1);
    for key in [&total, &purpose, &parent] {
        assert_eq!(
            db.get::<_, i64>(key).await.unwrap(),
            1,
            "only one request was admitted"
        );
    }
    assert_eq!(db.get::<_, i64>(&local).await.unwrap(), 144);

    let mut known = plain.clone();
    known.insert("x-dn7-network", HeaderValue::from_static("203.0.113.2"));
    known.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_device={}", crate::risk::token(s))).unwrap(),
    );
    s.remember_login_priority(&known).await;
    plain.insert("x-dn7-network", HeaderValue::from_static("198.51.100.5"));
    db.set_ex::<_, _, ()>(&total, 4079, 60).await.unwrap();
    let (recent, ordinary) = tokio::join!(biased; s.authz_budget(&known),s.authz_budget(&plain));
    recent.unwrap();
    assert_eq!(ordinary.unwrap_err().0, 429);
    assert_eq!(db.get::<_, i64>(&total).await.unwrap(), 4080);
    assert_eq!(db.get::<_, i64>(&purpose).await.unwrap(), 2);
    // Independent workers sharing Redis must not double-count the last slot.
    let mut sibling = s.clone();
    sibling.admissions = std::sync::Arc::new(crate::protection::Admissions::new(
        redis::Client::open(s.cfg.redis.as_str()).unwrap(),
    ));
    sibling.authz_budget(&known).await.unwrap();
    for _ in 0..3 {
        db.set_ex::<_, _, ()>(&total, 4799, 60).await.unwrap();
        let before: i64 = db.get(s.key("authz", "203.0.113.2")).await.unwrap();
        let (left, right) = tokio::join!(s.authz_budget(&known), sibling.authz_budget(&known));
        assert_ne!(left.is_ok(), right.is_ok());
        assert_eq!(db.get::<_, i64>(&total).await.unwrap(), 4800);
        assert_eq!(
            db.get::<_, i64>(s.key("authz", "203.0.113.2"))
                .await
                .unwrap(),
            before + 1
        );
    }
    drop(sibling);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn quota_captcha_proves_interaction_without_priority() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let s = &f.state;
    let mut db = s.redis.clone();
    let mut known = HeaderMap::new();
    let total = s.key("authz-total", "all");
    known.insert("x-dn7-network", HeaderValue::from_static("203.0.113.2"));
    known.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_device={}", crate::risk::token(s))).unwrap(),
    );
    // No interactive challenge conveys admission priority.
    db.set_ex::<_, _, ()>(&total, 4600, 60).await.unwrap();
    s.human_budget(&known, "human", "login").await.unwrap();
    assert_eq!(
        s.authz_step(&known, "direct-register").await.unwrap_err().0,
        429
    );
    assert_eq!(s.authz_step(&known, "direct").await.unwrap_err().0, 429);
    assert_eq!(
        s.authz_step(&known, "direct-login").await.unwrap_err().0,
        429
    );
    s.human_budget(&known, "human", "register").await.unwrap();
    assert_eq!(
        s.authz_step(&known, "direct-register").await.unwrap_err().0,
        429
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn quota_pressure_keeps_capacity_for_light_networks_and_real_proofs() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let s = &f.state;
    let mut db = s.redis.clone();
    let mut h = HeaderMap::new();
    let total = s.key("authz-total", "all");
    let capped = |res: crate::Result<()>| assert_eq!(res.unwrap_err().0, 429);
    h.insert("x-dn7-network", HeaderValue::from_static("192.0.2.7"));
    db.set_ex::<_, _, ()>(&total, 3600, 60).await.unwrap();
    db.set_ex::<_, _, ()>(s.key("authz", "192.0.2.7"), 40, 60)
        .await
        .unwrap();
    capped(s.authz_budget(&h).await);
    assert_eq!(db.get::<_, i64>(&total).await.unwrap(), 3600);
    h.insert("x-dn7-network", HeaderValue::from_static("198.51.100.6"));
    s.authz_budget(&h).await.unwrap();
    db.set_ex::<_, _, ()>(&total, 4200, 60).await.unwrap();
    let token = crate::risk::token(s);
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_device={token}")).unwrap(),
    );
    capped(s.authz_budget(&h).await);
    assert_eq!(db.get::<_, i64>(&total).await.unwrap(), 4200);

    assert_eq!(
        db.get::<_, i64>(s.key("quota-denied", "authz-total:all:headroom"))
            .await
            .unwrap(),
        1
    );
    s.remember_login_priority(&h).await;
    s.authz_budget(&h).await.unwrap();
    h.insert("x-dn7-network", HeaderValue::from_static("203.0.113.7"));
    capped(s.authz_budget(&h).await);
    h.insert("x-dn7-network", HeaderValue::from_static("198.51.100.6"));
    db.set_ex::<_, _, ()>(&total, 4800, 60).await.unwrap();
    capped(s.authz_budget(&h).await);
    // No verification path unlocks a session reserve.
    s.human_budget(&h, "human", "login").await.unwrap();
    s.human_budget(&h, "human", "forgot").await.unwrap();
    capped(s.authz_budget(&h).await);
    s.human_budget(&h, "human", "login").await.unwrap();
    capped(s.authz_budget(&h).await);
    db.set_ex::<_, _, ()>(&total, 4800, 60).await.unwrap();
    capped(s.authz_budget(&h).await);
    assert!(
        !db.exists::<_, bool>(s.key("authz-total-reserved", "all"))
            .await
            .unwrap()
    );
    // A saturated ordinary registration pool does not consume login capacity.
    h.remove("cookie");
    db.set_ex::<_, _, ()>(s.key("guest-alloc-human-step-purpose", "register"), 720, 60)
        .await
        .unwrap();
    capped(s.human_budget(&h, "human-step", "register").await);
    s.human_budget(&h, "human-step", "login").await.unwrap();
    assert_eq!(
        db.get::<_, i64>(s.key("guest-alloc", "human-step"))
            .await
            .unwrap(),
        1
    );
    // Two simultaneous eligible actions cannot both consume one final slot.
    db.set_ex::<_, _, ()>(&total, 4799, 60).await.unwrap();
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_device={token}")).unwrap(),
    );
    let (first, second) = tokio::join!(s.authz_budget(&h), s.authz_budget(&h));
    assert_ne!(first.is_ok(), second.is_ok());

    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn fair_limits_reject_locally_before_charging_totals_and_validate_reserves() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let (mut b, _) = f.enrolled_system_admin().await;
    let s = &f.state;
    let mut db = s.redis.clone();
    let mut h = HeaderMap::new();
    h.insert(
        "x-dn7-network",
        HeaderValue::from_static("2001:db8:5:1::/64"),
    );
    h.insert("x-dn7-peer", HeaderValue::from_static("2001:db8:5:1::1"));
    db.set_ex::<_, _, ()>(s.key("authz", "2001:db8:5:1::/64"), 144, 60)
        .await
        .unwrap();
    assert!(s.authz_budget(&h).await.is_err());
    assert!(
        !db.exists::<_, bool>(s.key("authz-total", "all"))
            .await
            .unwrap()
    );
    h.insert(
        "x-dn7-network",
        HeaderValue::from_static("2001:db8:5:2::/64"),
    );
    h.insert("x-dn7-peer", HeaderValue::from_static("2001:db8:5:2::1"));
    s.authz_budget(&h).await.unwrap();
    db.set_ex::<_, _, ()>(s.key("authz", "2001:db8:5::/48"), 288, 60)
        .await
        .unwrap();
    assert!(s.authz_budget(&h).await.is_err());
    assert_eq!(
        db.get::<_, i64>(s.key("authz-total", "all")).await.unwrap(),
        1
    );
    h.insert("x-dn7-network", HeaderValue::from_static("192.0.2.42"));
    h.insert("x-dn7-peer", HeaderValue::from_static("192.0.2.42"));
    db.set_ex::<_, _, ()>(s.key("authz-total", "all"), 4800, 60)
        .await
        .unwrap();
    db.set_ex::<_, _, ()>(s.key("guest-alloc", "end-session"), 960, 60)
        .await
        .unwrap();
    assert!(s.authz_budget(&h).await.is_err());
    f.browser().call("GET", "/logout", Value::Null, 429).await;
    b.call("GET", "/logout", Value::Null, 303).await;
    let cookie = &b.cookies["dn7_session"];
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_session={cookie}")).unwrap(),
    );
    s.authz_budget(&h).await.unwrap();
    // The reserved pool itself is bounded and is never reset by denials.
    db.set_ex::<_, _, ()>(s.key("authz-total-reserved", "all"), 1200, 60)
        .await
        .unwrap();
    assert!(s.authz_budget(&h).await.is_err());
    db.set_ex::<_, _, ()>(s.key("authz-total-reserved", "all"), 1, 60)
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET last_seen=now()-interval '8 days' WHERE user_id=10001")
        .execute(&s.pool)
        .await
        .unwrap();
    assert!(s.authz_budget(&h).await.is_err());
    b.call("GET", "/logout", Value::Null, 429).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn ipv6_endpoint_limit_covers_sibling_networks() {
    use axum::extract::ConnectInfo;
    use redis::AsyncCommands;
    let f = mailbox().await;
    for n in 1..=4 {
        f.state
            .rate("forgot", &format!("2001:db8:1:{n}::1"), 1, 600)
            .await
            .unwrap();
    }
    assert!(
        f.state
            .rate("forgot", "2001:db8:1:5::1", 1, 600)
            .await
            .is_err()
    );
    assert_eq!(
        f.state
            .network_count("forgot", "2001:db8:1:6::/64")
            .await
            .unwrap(),
        1
    );
    f.state
        .rate("forgot", "2001:db8:2:1::1", 1, 600)
        .await
        .unwrap();
    // The verification endpoint batches its own counters, separate from rate().
    f.state
        .redis
        .clone()
        .set_ex::<_, _, ()>(f.state.key("verify-network", "2001:db8:1::/48"), 960, 600)
        .await
        .unwrap();
    let req = Request::post("/api/v1/auth/verify/start")
        .extension(ConnectInfo(
            "[2001:db8:1:8::1]:443"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        ))
        .header("origin", ORIGIN)
        .header("x-dn7-request", "1")
        .header("content-type", "application/json")
        .body(Body::from(json!({"action":"login"}).to_string()))
        .unwrap();
    let status = f.router.clone().oneshot(req).await.unwrap().status();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn mailbox_verification_login_step_and_password_recovery() {
    let f = mailbox().await;
    let (mut system_admin, authenticator) = f.enrolled_system_admin().await;
    let mut b = f.browser();
    let first = "spring@example.invalid";
    let second = "forest@example.invalid";
    let mut data = registration("Springleaf");
    data["email"] = json!(first);
    let registered = b.post("auth/register", data, 200).await;
    let uid = registered["user"]["id"].as_i64().unwrap();
    assert!(registered["user"]["email"].is_null());
    let text = pending(&f.state, uid, first, "DN7 ID 邮箱验证码").await;
    let wrong = b
        .post(
            "account/email/finish",
            json!({"ticket":registered["verify_email"]["ticket"],"code":"invalid"}),
            401,
        )
        .await;
    assert_eq!(wrong["reason"], "email_code_incorrect");
    b.post(
        "account/email/finish",
        json!({"ticket":registered["verify_email"]["ticket"],"code":digits(&text)}),
        200,
    )
    .await;
    assert_eq!(b.get("session", 200).await["user"]["email"], first);
    // Exhaustion cannot be bypassed by submitting the correct code later.
    let limited = b
        .post(
            "account/email/start",
            json!({"password":PASSWORD,"email":"limited@example.invalid"}),
            200,
        )
        .await;
    let proof = pending(
        &f.state,
        uid,
        "limited@example.invalid",
        "DN7 ID 邮箱验证码",
    )
    .await;
    let previous = pending(&f.state, uid, first, "DN7 ID 原邮箱验证码").await;
    for index in 1..=5 {
        let rejected = b
            .post(
                "account/email/finish",
                json!({"ticket":limited["ticket"],"code":"invalid"}),
                401,
            )
            .await;
        let expected = if index == 5 {
            "email_limit"
        } else {
            "email_change_incorrect"
        };
        assert_eq!(rejected["reason"], expected);
    }
    b.post(
        "account/email/finish",
        json!({"ticket":limited["ticket"],"code":digits(&proof),"old_code":digits(&previous)}),
        429,
    )
    .await;
    let change = b
        .post(
            "account/email/start",
            json!({"password":PASSWORD,"email":second}),
            200,
        )
        .await;
    assert_eq!(change["old_required"], true);
    let old = pending(&f.state, uid, first, "DN7 ID 原邮箱验证码").await;
    let new = pending(&f.state, uid, second, "DN7 ID 邮箱验证码").await;
    for pair in [
        (digits(&old).to_string(), "invalid".to_string()),
        ("invalid".to_string(), digits(&new).to_string()),
    ] {
        let wrong = b
            .post(
                "account/email/finish",
                json!({"ticket":change["ticket"],"old_code":pair.0,"code":pair.1}),
                401,
            )
            .await;
        assert_eq!(wrong["reason"], "email_change_incorrect");
    }
    b.post(
        "account/email/finish",
        json!({"ticket":change["ticket"],"old_code":digits(&old),"code":digits(&new)}),
        200,
    )
    .await;
    assert_eq!(b.get("session", 200).await["user"]["email"], second);
    let reused = b
        .post(
            "account/email/finish",
            json!({"ticket":change["ticket"],"old_code":digits(&old),"code":digits(&new)}),
            400,
        )
        .await;
    assert_eq!(reused["reason"], "email_expired");
    b.post("auth/logout", json!({}), 200).await;
    sqlx::query("INSERT INTO audit(user_id,action,ip) SELECT $1,'login.failed','local' FROM generate_series(1,3)")
       .bind(uid).execute(&f.state.pool).await.unwrap();
    let alerts = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM outbox WHERE user_id=$1 AND kind='notice' AND payload='login.failed'",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(alerts, 1, "one notification per short failure window");
    let risk = b
        .post(
            "auth/login",
            json!({"login":second,"password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(risk["status"], "mail_check");
    let alerts = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM outbox WHERE user_id=$1 AND kind='notice' AND payload='security.login_check'",
    )
    .bind(uid)
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(
        alerts, 1,
        "notify the user when extra verification is needed"
    );
    assert!(b.get("session", 200).await["user"].is_null());
    let text = pending(&f.state, uid, second, "DN7 ID 登录验证码").await;
    let wrong = b
        .post(
            "auth/mail_check",
            json!({"ticket":risk["ticket"],"code":"invalid"}),
            401,
        )
        .await;
    assert_eq!(wrong["reason"], "login_code_incorrect");
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM audit WHERE user_id=$1 AND action='security.verification_failed' AND detail->>'factor'='login_mail'").bind(uid).fetch_one(&f.state.pool).await.unwrap(),1);
    b.post(
        "auth/mail_check",
        json!({"ticket":risk["ticket"],"code":digits(&text)}),
        200,
    )
    .await;
    let enrollment = b
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let generator = totp_rs::TOTP::from_url(enrollment["uri"].as_str().unwrap()).unwrap();
    let issued = b
        .post(
            "account/totp/finish",
            json!({"ticket":enrollment["ticket"],"otp":generator.generate_current().unwrap()}),
            200,
        )
        .await;
    b.post("auth/forgot", json!({"login":second}), 200).await;
    let text = pending(&f.state, uid, second, "DN7 ID 重置密码").await;
    let ticket = text
        .split_once("#ticket=")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    let hint = b
        .post("auth/reset/context", json!({"ticket":ticket}), 200)
        .await;
    assert_eq!(hint, json!({"username":"Springleaf"}));
    let new = "DNTrees4River2";
    b.post(
        "auth/reset",
        json!({"ticket":ticket,"password":new,"confirm":new}),
        200,
    )
    .await;
    b.post("auth/reset/context", json!({"ticket":ticket}), 400)
        .await;
    assert!(b.get("session", 200).await["user"].is_null());
    let result = b
        .post("auth/login", json!({"login":second,"password":new}), 200)
        .await;
    assert_eq!(result["status"], "second");
    assert_eq!(result["otp"], true);
    sqlx::raw_sql("INSERT INTO clients(id,service_key,name,secret_hash,home,callbacks,policy,enabled,app_type,sector) VALUES
       ('local-app','test','Test One','fixture','https://example.invalid',ARRAY['https://example.invalid/return'],'open',true,'internal',NULL),
       ('partner',NULL,'Test Two','fixture','https://partner.invalid',ARRAY['https://partner.invalid/return'],'open',true,'authorized','partner.invalid'),
       ('private',NULL,'With restricted access','fixture','https://internal.invalid',ARRAY['https://internal.invalid/return'],'any',false,'authorized','internal.invalid');
       INSERT INTO clients(id,service_key,name,secret_hash,home,callbacks,policy,enabled,app_type,debug_parent,debug_secret,debug_until) VALUES
       ('debug-child',NULL,'Test One','fixture','https://localhost',ARRAY['https://localhost/return'],'open',true,'internal','local-app','encrypted fixture',now()+interval '30 days');")
        .execute(&f.state.pool).await.unwrap();
    sqlx::query("INSERT INTO grants(user_id,client_id) VALUES($1,'debug-child'),($1,'partner')")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let contact = "recovery@example.invalid";
    let begin = b
        .post(
            "auth/appeal/start",
            json!({"login":"Springleaf","contact":contact}),
            200,
        )
        .await;
    let verification = pending(&f.state, 0, contact, "DN7 ID 申诉邮箱验证码").await;
    let draft = b
        .post(
            "auth/appeal/confirm",
            json!({"email_ticket":begin["email_ticket"],"email_code":digits(&verification)}),
            200,
        )
        .await;
    // The appeal form explicitly asks for the Beijing registration month.
    // A UTC timestamp prefix is the previous month for eight hours at rollover.
    let registered_at =
        chrono::DateTime::parse_from_rfc3339(registered["user"]["created_at"].as_str().unwrap())
            .unwrap();
    let month = registered_at
        .with_timezone(&chrono::FixedOffset::east_opt(8 * 3600).unwrap())
        .format("%Y-%m")
        .to_string();
    let proof_data = json!({"ticket":draft["ticket"],"passwords":[PASSWORD],"prior_email":first,"month":month,"recovery_code":issued["codes"][0]});
    let prepared = b
        .post("auth/appeal/evidence", proof_data.clone(), 200)
        .await;
    assert!(prepared.get("score").is_none() && prepared.get("proof").is_none());
    b.post("auth/appeal/evidence", proof_data, 400).await;
    assert_eq!(prepared["apps"].as_array().unwrap().len(), 3);
    assert!(!prepared.to_string().contains("debug-child"));
    assert!(
        prepared["apps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|app| app["id"] == "private")
    );
    assert!(
        prepared["apps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item.get("used").is_none())
    );
    let form = json!({"ticket":prepared["ticket"],"apps":["local-app","partner"],"reason":"无法访问原邮箱和二次验证设备，请协助核验。"});
    let appeal = b.post("auth/appeal", form.clone(), 200).await;
    assert!(appeal.get("user_id").is_none());
    b.post("auth/appeal", form, 400).await;
    let id = &appeal["id"];
    let view = system_admin
        .post("admin/appeals/view", json!({"id":id}), 200)
        .await;
    assert_eq!(view["user_id"], uid);
    assert_eq!(view["state"], "pending");
    assert_eq!(view["proof"], "code");
    assert_eq!(view["evidence"]["apps"]["score"], 20);
    assert_eq!(view["evidence"]["month"]["score"], 10);
    assert_eq!(view["score"], view["possible"]);
    assert!(!view.to_string().contains(PASSWORD));
    assert!(
        !view
            .to_string()
            .contains(issued["codes"][0].as_str().unwrap())
    );
    let approval = json!({"id":id,"decision":"approve","verified":true});
    system_admin
        .post("admin/appeals/decide", approval.clone(), 403)
        .await;
    let proof = authenticator.generate(chrono::Utc::now().timestamp() as u64 + 30);
    system_admin
        .post(
            "admin/appeals/unlock",
            json!({"password":PASSWORD,"otp":proof}),
            200,
        )
        .await;
    system_admin
        .post(
            "admin/appeals/decide",
            json!({"id":id,"decision":"approve"}),
            400,
        )
        .await;
    system_admin
        .post("admin/appeals/decide", approval.clone(), 200)
        .await;
    system_admin
        .post("admin/appeals/decide", approval, 409)
        .await;
    let notice = pending(&f.state, uid, second, "DN7 ID 账号申诉通知").await;
    assert!(notice.contains("#object="));
    crate::jobs::clean(&f.state).await.unwrap();
    let state = system_admin
        .post("admin/appeals/view", json!({"id":id}), 200)
        .await;
    assert_eq!(state["state"], "waiting");
    assert!(state["last_sent"].is_null());
    sqlx::query("UPDATE appeals SET due=now()-interval '1 minute' WHERE id=$1")
        .bind(id.as_str().unwrap().parse::<Uuid>().unwrap())
        .execute(&f.state.pool)
        .await
        .unwrap();
    crate::jobs::clean(&f.state).await.unwrap();
    let text = pending(&f.state, uid, contact, "DN7 ID 重置密码").await;
    let ticket = text
        .split_once("#ticket=")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(
        system_admin
            .post("admin/appeals/view", json!({"id":id}), 200)
            .await["state"],
        "ready"
    );
    sqlx::query("UPDATE appeals SET last_sent=now()-interval '16 minutes' WHERE id=$1")
        .bind(id.as_str().unwrap().parse::<Uuid>().unwrap())
        .execute(&f.state.pool)
        .await
        .unwrap();
    b.post(
        "auth/appeal/resend",
        json!({"id":id,"contact":contact}),
        200,
    )
    .await;
    let replacement = pending(&f.state, uid, contact, "DN7 ID 重置密码").await;
    let next = link(&replacement, "#ticket=");
    assert_ne!(ticket, next);
    b.post(
        "auth/reset",
        json!({"ticket":ticket,"password":PASSWORD,"confirm":PASSWORD}),
        400,
    )
    .await;
    let ticket = next;
    b.post(
        "auth/reset",
        json!({"ticket":ticket,"password":PASSWORD,"confirm":PASSWORD}),
        200,
    )
    .await;
    let restored = b
        .post(
            "auth/login",
            json!({"login":contact,"password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(restored["status"], "ok");
    assert_eq!(restored["user"]["id"], uid);
    let grants = sqlx::query_as::<_, (String, bool)>(
        "SELECT client_id,revoked_at IS NOT NULL FROM grants WHERE user_id=$1 ORDER BY client_id",
    )
    .bind(uid)
    .fetch_all(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(
        grants,
        vec![("debug-child".into(), false), ("partner".into(), true)]
    );
    assert_eq!(restored["user"]["totp_enabled"], false);
    assert_eq!(
        system_admin
            .post("admin/appeals/view", json!({"id":id}), 200)
            .await["state"],
        "recovered"
    );
    assert_eq!(b.get("account/codes", 200).await["remaining"], 0);
    b.post(
        "auth/reset",
        json!({"ticket":ticket,"password":PASSWORD,"confirm":PASSWORD}),
        400,
    )
    .await;
    system_admin
        .post("admin/reset", json!({"id":10001,"reason":"已核实"}), 400)
        .await;
    f.close().await;
}

async fn verified_signup_request(s: &State, b: &mut Browser, email: &str, name: &str) -> Value {
    let start = b
        .post("auth/verify/start", json!({"action":"register"}), 200)
        .await;
    assert_eq!(start["stage"], "challenge");
    assert_eq!(start["email_required"], true);
    let step = b
        .post(
            "auth/verify/solve",
            json!({"ticket":start["ticket"],"action":"register","alternative":true}),
            200,
        )
        .await;
    assert!(
        s.lookup("human-step", start["ticket"].as_str().unwrap(), false)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(step["method"], "audio");
    assert!(
        step["audio"]
            .as_str()
            .unwrap()
            .starts_with("data:audio/wav;base64,")
    );
    assert!(step.get("answer").is_none());
    // This fixture is private to the test service. It uses the same handler, not a test-only pass.
    let fixture = s
        .lookup("human-step", step["ticket"].as_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap();
    let checked = b
        .post(
            "auth/verify/solve",
            json!({"action":"register","ticket":step["ticket"],"answer":fixture["answer"]}),
            200,
        )
        .await;
    assert_eq!(checked["stage"], "passed");
    let mail = b
        .post(
            "auth/register/email",
            json!({"email":email,"human_ticket":checked["ticket"]}),
            200,
        )
        .await;
    let text = pending(s, 0, email, "DN7 ID 注册验证码").await;
    let mut data = registration(name);
    data["email_ticket"] = mail["ticket"].clone();
    data["email_code"] = json!(digits(&text));
    data["email"] = json!(email);
    data
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn third_and_released_registration_verify_first_with_atomic_limits() {
    let f = mailbox().await;
    let (mut system_admin, _) = f.enrolled_system_admin().await;
    let mut b = f.browser();
    for name in ["FirstUser", "SecondUser"] {
        b.post("auth/register", registration(name), 200).await;
        b.post("auth/logout", json!({}), 200).await;
    }
    // A new context in the same cohort still needs a challenge and a verified
    // address. Shared-network users can prove eligibility without an exception.
    let mut peer = f.browser();
    let review = peer
        .post("auth/verify/start", json!({"action":"register"}), 200)
        .await;
    assert_eq!(review["stage"], "challenge");
    assert_eq!(review["email_required"], true);
    let a = verified_signup_request(&f.state, &mut b, "third@example.invalid", "ThirdUser").await;
    let mut bad = a.clone();
    bad["email_code"] = json!("invalid");
    b.post("auth/register", bad, 400).await;
    let mut c = f.browser();
    c.cookies = b.cookies.clone();
    let d = verified_signup_request(&f.state, &mut c, "other@example.invalid", "OtherUser").await;
    let (first, second) = tokio::join!(
        b.request("POST", "/api/v1/auth/register", a),
        c.request("POST", "/api/v1/auth/register", d)
    );
    let (winner, loser) = if first.0 == StatusCode::OK {
        (&first, &second)
    } else {
        (&second, &first)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert!(winner.1["user"]["email"].is_string());
    assert_eq!(loser.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(loser.1["error"], "environment");
    if second.0 == StatusCode::OK {
        c.post("auth/logout", json!({}), 200).await;
    }
    c.post("auth/verify/start", json!({"action":"register"}), 429)
        .await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM registration_hits")
            .fetch_one(&f.state.pool)
            .await
            .unwrap(),
        3
    );
    let events = system_admin
        .get("admin/risk/events?view=blocked", 200)
        .await;
    system_admin
        .post(
            "admin/risk/release",
            json!({"id":events["items"][0]["id"],"reason":"已核实"}),
            200,
        )
        .await;
    let data = verified_signup_request(&f.state, &mut c, "last@example.invalid", "LastUser").await;
    c.post("auth/register", data, 200).await;
    c.post("auth/logout", json!({}), 200).await;
    c.post("auth/verify/start", json!({"action":"register"}), 429)
        .await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM registration_hits WHERE exception")
            .fetch_one(&f.state.pool)
            .await
            .unwrap(),
        1
    );
    f.close().await;
}

async fn appeal(s: &State, b: &mut Browser, login: &str, email: &str, values: Value) -> Value {
    let start = b
        .post(
            "auth/appeal/start",
            json!({"login":login,"contact":email}),
            200,
        )
        .await;
    let text = pending(s, 0, email, "DN7 ID 申诉邮箱验证码").await;
    let draft = b
        .post(
            "auth/appeal/confirm",
            json!({"email_ticket":start["email_ticket"],"email_code":digits(&text)}),
            200,
        )
        .await;
    let mut v = values;
    v["ticket"] = draft["ticket"].clone();
    let q = b.post("auth/appeal/evidence", v, 200).await;
    assert_eq!(q.as_object().unwrap().len(), 2);
    for choice in q["apps"].as_array().unwrap() {
        assert!(choice.get("used").is_none())
    }
    let r = b
        .post(
            "auth/appeal",
            json!({"ticket":q["ticket"],"apps":[],"reason":"账号无法登录，需要核验原有登录方式。"}),
            200,
        )
        .await;
    assert_eq!(r.as_object().unwrap().len(), 2);
    r["id"].clone()
}
async fn admin_unlock(admin: &mut Browser, otp: &totp_rs::TOTP) {
    let auth = otp.generate(chrono::Utc::now().timestamp() as u64 + 30);
    let v = admin
        .post(
            "admin/appeals/unlock",
            json!({"password":PASSWORD,"otp":auth}),
            200,
        )
        .await;
    let left = v["unlocked_until"].as_i64().unwrap() - chrono::Utc::now().timestamp();
    assert!((3597..=3600).contains(&left))
}
fn link<'a>(body: &'a str, tag: &str) -> &'a str {
    body.split_once(tag)
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap()
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn sparse_evidence_supplement_dispute_and_review_expiry() {
    let f = mailbox().await;
    let (mut system_admin, otp) = f.enrolled_system_admin().await;
    let mut b = f.browser();
    let user = b.post("auth/register", registration("MoonTest"), 200).await;
    let email = "help@example.invalid";
    let id = appeal(&f.state, &mut b, "MoonTest", email, json!({})).await;
    let key = id.as_str().unwrap().parse::<Uuid>().unwrap();
    let queued=sqlx::query_scalar::<_,bool>("SELECT state='scheduled' AND due-created_at BETWEEN interval '30 minutes' AND interval '120 minutes' FROM appeals WHERE id=$1").bind(key).fetch_one(&f.state.pool).await.unwrap();
    assert!(queued);
    sqlx::query("UPDATE appeals SET due=now() WHERE id=$1")
        .bind(key)
        .execute(&f.state.pool)
        .await
        .unwrap();
    crate::jobs::clean(&f.state).await.unwrap();
    let view = system_admin
        .post("admin/appeals/view", json!({"id":id}), 200)
        .await;
    assert_eq!(view["score"], 15);
    assert_eq!(view["possible"], 25);
    assert_eq!(view["state"], "supplement");
    assert_eq!(view["user_id"], user["user"]["id"]);
    let text = pending(&f.state, 0, email, "DN7 ID 申诉补充核验").await;
    let t = link(&text, "#supplement=");
    let data = json!({"ticket":t,"device":true,"password":PASSWORD,"supplement":"使用我原来登录的设备确认是本人申诉。"});
    b.post("auth/appeal/supplement", data.clone(), 200).await;
    b.post("auth/appeal/supplement", data, 400).await;
    admin_unlock(&mut system_admin, &otp).await;
    let approve = json!({"id":id,"decision":"approve","verified":true});
    system_admin
        .post("admin/appeals/decide", approve.clone(), 200)
        .await;
    assert_eq!(b.get("session", 200).await["appeal"]["state"], "waiting");
    b.post(
        "account/username",
        json!({"password":PASSWORD,"username":"ChangedName"}),
        409,
    )
    .await;
    b.post("auth/appeal/object", json!({"id":id,"confirm":true}), 200)
        .await;
    assert_eq!(b.get("session", 200).await["appeal"]["state"], "disputed");
    system_admin
        .post("admin/appeals/decide", approve, 409)
        .await;
    let admin_sid = sqlx::query_scalar::<_, String>("SELECT sid FROM sessions WHERE user_id=10001")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    f.state
        .put(
            "appeal-review",
            &admin_sid,
            &json!({"until":1,"version":1}),
            3600,
        )
        .await
        .unwrap();
    system_admin
        .post(
            "admin/appeals/decide",
            json!({"id":id,"decision":"deny"}),
            403,
        )
        .await;
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn scheduled_decline_does_not_disclose_a_target_or_hold_credentials() {
    let f = mailbox().await;
    let (mut system_admin, _) = f.enrolled_system_admin().await;
    let mut b = f.browser();
    let mut original = f.browser();
    original
        .post("auth/register", registration("FirstCase"), 200)
        .await;
    for (i, login) in ["FirstCase", "NoUserYet", "10001"].into_iter().enumerate() {
        let email = format!("mail{i}@example.invalid");
        let id = appeal(&f.state, &mut b, login, &email, json!({})).await;
        let key = id.as_str().unwrap().parse::<Uuid>().unwrap();
        let scheduled=sqlx::query_scalar::<_,bool>("SELECT state='scheduled' AND due-created_at BETWEEN interval '30 minutes' AND interval '120 minutes' FROM appeals WHERE id=$1").bind(key).fetch_one(&f.state.pool).await.unwrap();
        assert!(scheduled);
        sqlx::query("UPDATE appeals SET due=now() WHERE id=$1")
            .bind(key)
            .execute(&f.state.pool)
            .await
            .unwrap();
        crate::jobs::clean(&f.state).await.unwrap();
        assert_eq!(
            system_admin
                .post("admin/appeals/view", json!({"id":id}), 200)
                .await["state"],
            "denied"
        );
        let result = pending(&f.state, 0, &email, "DN7 ID 申诉结果").await;
        assert!(!result.contains("匹配度"));
    }
    sqlx::query("UPDATE appeals SET handled_at=now()-interval '91 days'")
        .execute(&f.state.pool)
        .await
        .unwrap();
    crate::jobs::clean(&f.state).await.unwrap();
    assert!(
        system_admin.get("admin/appeals?view=all", 200).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn competing_claims_are_compared_and_an_objection_requires_fresh_proof() {
    let f = mailbox().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    let mut user = f.browser();
    let uid = user
        .post("auth/register", registration("HarborOak"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let start = user
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let token = totp_rs::TOTP::from_url(start["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    let codes = user
        .post(
            "account/totp/finish",
            json!({"ticket":start["ticket"],"otp":token}),
            200,
        )
        .await;
    let a = appeal(
        &f.state,
        &mut user,
        "HarborOak",
        "first@example.invalid",
        json!({"recovery_code":codes["codes"][0]}),
    )
    .await;
    let b = appeal(
        &f.state,
        &mut user,
        &uid.to_string(),
        "second@example.invalid",
        json!({"recovery_code":codes["codes"][1]}),
    )
    .await;
    let view = admin.post("admin/appeals/view", json!({"id":a}), 200).await;
    assert_eq!(view["others"][0]["id"], b);
    assert!(view.get("link_tag").is_none() && view["others"][0].get("link_tag").is_none());
    let approve = json!({"id":a,"decision":"approve","verified":true});
    admin_unlock(&mut admin, &otp).await;
    admin
        .post("admin/appeals/decide", approve.clone(), 409)
        .await;
    admin
        .post(
            "admin/appeals/decide",
            json!({"id":b,"decision":"deny","reason":"与其他申请冲突"}),
            200,
        )
        .await;
    admin.post("admin/appeals/decide", approve, 200).await;
    user.post("auth/appeal/object", json!({"id":a,"confirm":true}), 200)
        .await;
    admin
        .post(
            "admin/appeals/decide",
            json!({"id":a,"decision":"supplement"}),
            200,
        )
        .await;
    let body = pending(&f.state, 0, "first@example.invalid", "DN7 ID 申诉补充核验").await;
    let mut proof =
        json!({"ticket":link(&body,"#supplement="),"supplement":"原登录设备出现问题，补充核验。"});
    user.post("auth/appeal/supplement", proof.clone(), 400)
        .await;
    proof["recovery_code"] = codes["codes"][2].clone();
    user.post("auth/appeal/supplement", proof, 200).await;
    let view = admin.post("admin/appeals/view", json!({"id":a}), 200).await;
    assert_eq!(view["state"], "pending");
    assert!(view["disputed_at"].is_string());
    sqlx::query("UPDATE users SET totp_counter=-1 WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let otp = totp_rs::TOTP::from_url(start["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    user.post(
        "account/exit",
        json!({"target":"compromised","confirm":true,"password":PASSWORD,"otp":otp}),
        200,
    )
    .await;
    let view = admin.post("admin/appeals/view", json!({"id":a}), 200).await;
    assert_eq!(view["state"], "closed");
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn stepup_first_email_reuses_login_but_change_always_needs_fresh_proof() {
    let f = mailbox().await;
    let _system_admin = f.enrolled_system_admin().await;
    let mut b = f.browser();
    let registered = b.post("auth/register", registration("PineSong"), 200).await;
    let uid = registered["user"]["id"].as_i64().unwrap();
    b.post("auth/logout", json!({}), 200).await;
    b.post(
        "auth/login",
        json!({"login":"PineSong","password":PASSWORD}),
        200,
    )
    .await;
    let first = "first@example.invalid";
    let next = "next@example.invalid";
    let start = b
        .post("account/email/start", json!({"email":first}), 200)
        .await;
    assert_eq!(start["old_required"], false);
    let new = pending(&f.state, uid, first, "DN7 ID 邮箱验证码").await;
    b.post(
        "account/email/finish",
        json!({"ticket":start["ticket"],"code":digits(&new)}),
        200,
    )
    .await;
    let p = b
        .post(
            "account/verify/finish",
            json!({"action":"email","target":next,"method":"password","password":PASSWORD}),
            200,
        )
        .await;
    b.post("account/email/start", json!({"email":next}), 400)
        .await;
    let start = b
        .post(
            "account/email/start",
            json!({"email":next,"verification":p["verification"]}),
            200,
        )
        .await;
    assert_eq!(start["old_required"], true);
    let new = pending(&f.state, uid, next, "DN7 ID 邮箱验证码").await;
    let old = pending(&f.state, uid, first, "DN7 ID 原邮箱验证码").await;
    let mut reply = json!({"ticket":start["ticket"],"code":digits(&new)});
    assert_eq!(
        b.post("account/email/finish", reply.clone(), 401).await["reason"],
        "email_change_incorrect"
    );
    reply["old_code"] = json!(digits(&old));
    b.post("account/email/finish", reply, 200).await;
    assert_eq!(b.get("session", 200).await["user"]["email"], next);
    f.close().await;
}
#[test]
fn email_mime_alternatives_and_legacy_queue_are_compatible() {
    use crate::mail::{Template, compose, envelope};
    let check_sender = |message: &lettre::Message| {
        use lettre::message::{Mailboxes, header};
        let senders = Mailboxes::from(message.headers().get::<header::From>().unwrap());
        let sender = senders.into_single().unwrap();
        assert_eq!(sender.name.as_deref(), Some("DN7-ID Security Center"));
        assert_eq!(sender.email.to_string(), "mail@example.invalid");
    };
    let from = "mail@example.invalid";
    let to = "recipient@example.invalid";
    for t in [
        Template::Bind("000105"),
        Template::Notice {
            action: "login",
            url: "https://example.invalid/account/security",
        },
    ] {
        let data = envelope(to, "zh-CN", t);
        let queued = serde_json::to_vec(&data).unwrap();
        assert!(queued.len() < 1024);
        let data = serde_json::from_slice(&queued).unwrap();
        let message = compose(from, &data).unwrap();
        let bytes = String::from_utf8(message.formatted()).unwrap();
        check_sender(&message);
        assert!(bytes.contains("multipart/alternative"));
        assert!(bytes.contains("multipart/related"));
        assert!(bytes.contains("Content-Disposition: inline"));
        assert!(bytes.contains("Content-ID: <dn7-id-logo@id.dn7.cn>"));
        assert!(bytes.contains("Content-Type: image/png"));
        assert!(!bytes.contains("Content-Disposition: attachment"));
        let plain = bytes.find("text/plain").unwrap();
        let html = bytes.find("text/html").unwrap();
        assert!(plain < html);
        assert_eq!(message.envelope().to().len(), 1);
        assert_eq!(message.envelope().to()[0].to_string(), to);
    }
    let old = json!({"subject":"Previous","body":"previous body","to":to});
    let message = compose("Old Name <mail@example.invalid>", &old).unwrap();
    let bytes = String::from_utf8(message.formatted()).unwrap();
    check_sender(&message);
    assert!(bytes.contains("previous body") && !bytes.contains("text/html"));
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn operators_can_decide_only_ordinary_cases_while_their_grant_is_active() {
    let f = mailbox().await;
    let (mut system, _) = f.enrolled_system_admin().await;
    let mut reviewer = f.browser();
    let staff = reviewer
        .post("auth/register", registration("StaffMember"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let mut member = f.browser();
    let uid = member
        .post("auth/register", registration("NormalMember"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let start = reviewer
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let otp = totp_rs::TOTP::from_url(start["uri"].as_str().unwrap()).unwrap();
    reviewer
        .post(
            "account/totp/finish",
            json!({"ticket":start["ticket"],"otp":otp.generate_current().unwrap()}),
            200,
        )
        .await;
    let grant = "INSERT INTO memberships(role_id,user_id) SELECT id,$1 FROM roles WHERE builtin AND name='DN7-ID 管理员'";
    sqlx::query(grant)
        .bind(staff)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(reviewer.get("session", 200).await["user"]["operator"], true);
    reviewer
        .post("account/factors/remove", json!({"id":"totp"}), 409)
        .await;
    reviewer
        .post("account/delete", json!({"confirm":true}), 409)
        .await;
    let create = |user: i64| {
        sqlx::query_scalar::<_,Uuid>("INSERT INTO appeals(login,user_id,revision,contact,reason,proof,score,possible,verified_contact,evidence)
       SELECT username,id,auth_version,'claimant@example.invalid','资料核验说明','device',60,100,true,
       '{\"apps\":{\"selected\":[\"PrivateApp\"],\"score\":20,\"possible\":20}}'::jsonb FROM users WHERE id=$1 RETURNING id")
       .bind(user).fetch_one(&f.state.pool)
    };
    let mine = create(staff).await.unwrap();
    let boss = create(10001).await.unwrap();
    let case = create(uid).await.unwrap();
    let second = create(uid).await.unwrap();
    let list = reviewer.get("admin/appeals?view=all", 200).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    let view = "admin/appeals/view";
    let decide = "admin/appeals/decide";
    admin_unlock(&mut reviewer, &otp).await;
    for id in [mine, boss] {
        reviewer.post(view, json!({"id":id}), 404).await;
        reviewer
            .post(
                decide,
                json!({"id":id,"decision":"deny","reason":"不可审核管理员"}),
                404,
            )
            .await;
    }
    let card = reviewer.post(view, json!({"id":case}), 200).await;
    assert_eq!(card["others"].as_array().unwrap().len(), 1);
    assert!(!card.to_string().contains("PrivateApp"));
    assert!(!card.to_string().contains("claimant@"));
    assert_eq!(card["evidence"]["apps"]["score"], 20);
    system.post(view, json!({"id":mine}), 200).await;
    reviewer
        .post(decide, json!({"id":second,"decision":"deny"}), 400)
        .await;
    reviewer
        .post(
            decide,
            json!({"id":second,"decision":"deny","reason":"资料冲突"}),
            200,
        )
        .await;
    reviewer
        .post(
            decide,
            json!({"id":case,"decision":"approve","verified":true}),
            200,
        )
        .await;
    assert_eq!(
        reviewer.post(view, json!({"id":case}), 200).await["state"],
        "waiting"
    );
    sqlx::query("UPDATE memberships SET expires_at=now() WHERE user_id=$1")
        .bind(staff)
        .execute(&f.state.pool)
        .await
        .unwrap();
    reviewer.get("admin/appeals", 403).await;
    reviewer
        .post(
            decide,
            json!({"id":case,"decision":"deny","reason":"授权已过期"}),
            403,
        )
        .await;
    assert_eq!(
        reviewer.get("session", 200).await["user"]["operator"],
        false
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn direct_registration_requires_id_email_proof_and_reuses_risk_checks() {
    use axum::{Json, extract::State as S, http::HeaderMap};
    let f = mailbox().await;
    let _admin = f.enrolled_system_admin().await;
    let mut b = f.browser();
    // Exercise the same ID handlers the custom dispatcher invokes. No
    // network worker is started and the address is reserved for testing.
    let mut h = HeaderMap::new();
    h.insert("x-dn7-direct", "local-mail-flow".parse().unwrap());
    h.insert("x-dn7-app", "test-app".parse().unwrap());
    h.insert("x-dn7-language", "zh-CN".parse().unwrap());
    h.insert("x-dn7-network", "local".parse().unwrap());
    h.insert("user-agent", b.device.parse().unwrap());
    let check = crate::risk::verify::start(
        S(f.state.clone()),
        h.clone(),
        Json(json!({"action":"register"})),
    )
    .await
    .unwrap();
    let cookie = check.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    h.insert("cookie", cookie.parse().unwrap());
    let checked: Value =
        serde_json::from_slice(&to_bytes(check.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(checked["stage"], "passed");
    let email = "custom@example.invalid";
    let mut fields = registration("CustomMail");
    fields["email"] = json!(email);
    let rejected = crate::auth::register(S(f.state.clone()), h.clone(), Json(fields.clone()))
        .await
        .unwrap_err();
    assert_eq!(rejected.0, StatusCode::FORBIDDEN);
    let sent = crate::risk::registration::send(
        S(f.state.clone()),
        h.clone(),
        Json(json!({"email":email,"human_ticket":checked["ticket"]})),
    )
    .await
    .unwrap();
    let mail = pending(&f.state, 0, email, "DN7 ID 注册验证码").await;
    fields["email_ticket"] = sent.0["ticket"].clone();
    let proof = f
        .state
        .lookup("signup", sent.0["ticket"].as_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        proof["interactive"], false,
        "optional email cannot upgrade an automatic proof"
    );
    fields["email_code"] = json!("invalid");
    let wrong = crate::auth::register(S(f.state.clone()), h.clone(), Json(fields.clone()))
        .await
        .unwrap_err();
    assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
    fields["email_code"] = json!(digits(&mail));
    let signed = crate::auth::register(S(f.state.clone()), h, Json(fields))
        .await
        .unwrap();
    for cookie in signed.headers().get_all("set-cookie") {
        let (key, value) = cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap();
        b.cookies.insert(key.to_string(), value.to_string());
    }
    let body: Value =
        serde_json::from_slice(&to_bytes(signed.into_body(), 4096).await.unwrap()).unwrap();
    assert!(body.get("user").is_none());
    assert_eq!(body["status"], "signed_in");
    assert_eq!(b.get("session", 200).await["user"]["email"], email);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn admission_busy_source_preserves_other_callers_and_session_reserve() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let (b, _) = f.enrolled_system_admin().await;
    let s = &f.state;
    let mut h = HeaderMap::new();
    h.insert("x-dn7-network", HeaderValue::from_static("192.0.2.42"));
    let mut member = h.clone();
    member.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_session={}", b.cookies["dn7_session"])).unwrap(),
    );
    let mut neighbor = HeaderMap::new();
    neighbor.insert("x-dn7-network", HeaderValue::from_static("198.51.100.7"));
    // A single poll on the current-thread runtime fills only this source's queue.
    let (a, b1, c, d, e, f1, g, i, capped, live, independent) = tokio::join!(biased;
        s.authz_budget(&h),s.authz_budget(&h),s.authz_budget(&h),s.authz_budget(&h),
        s.authz_budget(&h),s.authz_budget(&h),s.authz_budget(&h),s.authz_budget(&h),
        s.authz_budget(&h),s.authz_budget(&member),s.authz_budget(&neighbor));
    for result in [a, b1, c, d, e, f1, g, i, live, independent] {
        result.unwrap();
    }
    assert_eq!(capped.unwrap_err().0, 429);
    let mut db = s.redis.clone();
    assert_eq!(
        db.get::<_, i64>(s.key("authz-total", "all")).await.unwrap(),
        9
    );
    assert_eq!(
        db.get::<_, i64>(s.key("authz-total-reserved", "all"))
            .await
            .unwrap(),
        1
    );
    s.authz_budget(&h).await.unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn quota_only_valid_operations_use_shared_capacity_and_reserve_is_per_account() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let mut db = f.state.redis.clone();
    f.browser()
        .call(
            "GET",
            "/oauth/authorize?client_id=unregistered",
            Value::Null,
            400,
        )
        .await;
    assert!(
        !db.exists::<_, bool>(f.state.key("authz-total", "all"))
            .await
            .unwrap()
    );
    let (b, _) = f.enrolled_system_admin().await;
    let s = &f.state;
    let mut h = HeaderMap::new();
    h.insert("x-dn7-network", HeaderValue::from_static("192.0.2.42"));
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_session={}", b.cookies["dn7_session"])).unwrap(),
    );
    db.set_ex::<_, _, ()>(s.key("authz-total", "all"), 4800, 60)
        .await
        .unwrap();
    let by_purpose = s.key("authz-reserved-purpose", "authorize");
    db.set_ex::<_, _, ()>(&by_purpose, 900, 60).await.unwrap();
    assert_eq!(s.authz_budget(&h).await.unwrap_err().0, 429);
    assert!(
        !db.exists::<_, bool>(s.key("authz-reserved-user", "10001"))
            .await
            .unwrap()
    );
    db.del::<_, ()>(&by_purpose).await.unwrap();
    db.set_ex::<_, _, ()>(s.key("authz-reserved-user", "10001"), 24, 60)
        .await
        .unwrap();
    assert_eq!(s.authz_budget(&h).await.unwrap_err().0, 429);
    assert!(
        !db.exists::<_, bool>(s.key("authz-total-reserved", "all"))
            .await
            .unwrap()
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn quota_issuance_is_charged_by_authenticated_application_and_purpose() {
    use redis::AsyncCommands;
    let f = mailbox().await;
    let s = &f.state;
    let mut db = s.redis.clone();
    db.set_ex::<_, _, ()>(s.key("app-login", "drive"), 179, 60)
        .await
        .unwrap();
    db.set_ex::<_, _, ()>(s.key("guest-alloc", "browser-login"), 960, 60)
        .await
        .unwrap();
    let (first, second, other, quit) = tokio::join!(
        s.issuance_budget("drive", false),
        s.issuance_budget("drive", false),
        s.issuance_budget("dist", false),
        s.issuance_budget("drive", true)
    );
    assert_ne!(first.is_ok(), second.is_ok());
    other.unwrap();
    quit.unwrap();
    assert_eq!(
        db.get::<_, i64>(s.key("app-issuance", "app-login"))
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        db.get::<_, i64>(s.key("app-issuance", "app-logout"))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        db.get::<_, i64>(s.key("quota-denied", "app:app-login:client"))
            .await
            .unwrap(),
        1
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn verify_shared_network_escalates_without_blocking_every_device() {
    use redis::AsyncCommands;
    let f = mailbox().await;
    let s = &f.state;
    let mut db = s.redis.clone();
    let net = s.key("verify-network", "local");
    db.set_ex::<_, _, ()>(&net, 60, 600).await.unwrap();
    let mut b = f.browser();
    let reply = b
        .post("auth/verify/start", json!({"action":"login"}), 200)
        .await;
    assert_eq!(reply["stage"], "challenge");
    db.set_ex::<_, _, ()>(&net, 240, 600).await.unwrap();
    b.post("auth/verify/start", json!({"action":"login"}), 429)
        .await;
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn quota_new_device_needs_server_login_history() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let _ = f.enrolled_system_admin().await;
    let mut b = f.browser();
    b.post("auth/register", registration("KnownHistory"), 200)
        .await;
    let s = &f.state;
    let mut h = HeaderMap::new();
    let token = &b.cookies["dn7_device"];
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_device={token}")).unwrap(),
    );
    h.insert("user-agent", HeaderValue::from_static(b.device));
    h.insert("x-dn7-network", HeaderValue::from_static("local"));
    let mut db = s.redis.clone();
    let total = s.key("authz-total", "all");
    db.set_ex::<_, _, ()>(&total, 4200, 60).await.unwrap();
    assert_eq!(s.authz_budget(&h).await.unwrap_err().0, 429);
    b.post("auth/logout", json!({}), 200).await;
    sqlx::query(
        "UPDATE users SET created_at=now()-interval '2 days' WHERE lower(username)='knownhistory'",
    )
    .execute(&s.pool)
    .await
    .unwrap();
    b.post(
        "auth/login",
        json!({"login":"KnownHistory","password":PASSWORD}),
        200,
    )
    .await;
    s.authz_budget(&h).await.unwrap();
    let key = "user:10001";
    let uid: i64 = sqlx::query_scalar("SELECT id FROM users WHERE lower(username)='knownhistory'")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    let subject = crate::auth::failure_subject(Some(uid), "");
    let guest = HeaderMap::new();
    crate::auth::retry_login(s, &guest, Some(uid), &subject, 10)
        .await
        .unwrap();
    assert_eq!(
        crate::auth::retry_login(s, &guest, Some(uid), &subject, 10)
            .await
            .unwrap_err()
            .0,
        429
    );
    crate::auth::retry_login(s, &h, Some(uid), &subject, 10)
        .await
        .unwrap();
    assert_eq!(
        crate::auth::retry_login(s, &h, Some(uid), &subject, 10)
            .await
            .unwrap_err()
            .0,
        429
    );
    db.set_ex::<_, _, ()>(s.key("login-retry", key), 4, 30)
        .await
        .unwrap();
    assert_eq!(
        crate::auth::retry_login(s, &h, Some(10001), key, 10)
            .await
            .unwrap_err()
            .0,
        429
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn mail_verification_failures_are_counted_and_notices_coalesce() {
    use redis::AsyncCommands;
    let f = mailbox().await;
    let (mut b, _) = f.enrolled_system_admin().await;
    let s = &f.state;
    sqlx::query("UPDATE users SET email='account@example.invalid' WHERE id=10001")
        .execute(&s.pool)
        .await
        .unwrap();
    let request = json!({"action":"codes","method":"password_otp","password":"invalid test value"});
    for _ in 0..2 {
        b.post("account/verify/finish", request.clone(), 401).await;
    }
    let (records,notifications):(i64,i64)=sqlx::query_as("SELECT
      (SELECT count(*) FROM audit WHERE user_id=10001 AND action='security.verification_failed'),
      (SELECT count(*) FROM outbox WHERE user_id=10001 AND kind='notice' AND payload='security.verification_failed')")
      .fetch_one(&s.pool).await.unwrap();
    assert_eq!((records, notifications), (2, 1));
    let key = s.key("fail-day-sensitive", "10001");
    let mut db = s.redis.clone();
    assert_eq!(db.zcard::<_, i64>(&key).await.unwrap(), 2);
    assert!(
        !db.exists::<_, bool>(s.key("fail", "user:10001"))
            .await
            .unwrap()
    );
    let until = chrono::Utc::now().timestamp() + 60;
    let items: Vec<_> = (0..18).map(|i| (until, format!("attempt-{i}"))).collect();
    db.zadd_multiple::<_, _, _, ()>(&key, &items).await.unwrap();
    b.post("account/verify/finish", request, 429).await;
    assert_eq!(db.zcard::<_, i64>(&key).await.unwrap(), 20);
    b.post("auth/logout", json!({}), 200).await;
    let second = b
        .post(
            "auth/login",
            json!({"login":"AdminDemo","password":PASSWORD}),
            200,
        )
        .await;
    b.post(
        "auth/second",
        json!({"ticket":second["ticket"],"otp":"invalid"}),
        401,
    )
    .await;
    assert_eq!(
        db.zcard::<_, i64>(s.key("fail-day-second", "10001"))
            .await
            .unwrap(),
        1
    );
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn mail_daily_delivery_is_shared_by_address_with_recovery_reserve() {
    use crate::mail::{Template, localized};
    let f = mailbox().await;
    let s = &f.state;
    let to = "shared@example.invalid";
    for i in 0..10 {
        let kind = if i % 2 == 0 {
            Template::Signup("012345")
        } else {
            Template::Contact("012345")
        };
        localized(&s.pool, s, 0, to, "en", kind).await.unwrap();
    }
    assert_eq!(
        localized(
            &s.pool,
            s,
            0,
            "SHARED@EXAMPLE.INVALID",
            "en",
            Template::LoginCode("012345")
        )
        .await
        .unwrap_err()
        .0,
        429
    );
    localized(
        &s.pool,
        s,
        0,
        to,
        "en",
        Template::Reset("https://example.invalid/"),
    )
    .await
    .unwrap();
    localized(
        &s.pool,
        s,
        0,
        "other@example.invalid",
        "en",
        Template::Bind("012345"),
    )
    .await
    .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox WHERE kind='mail'")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(count, 12);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn mail_delivery_reserves_shared_security_capacity_and_coalesces_alerts() {
    use crate::mail::budget::Class;
    use redis::AsyncCommands;
    let f = mailbox().await;
    let s = &f.state;
    let address = "alerts@example.invalid";
    let mut db = s.redis.clone();
    let expiry = chrono::Utc::now().timestamp() + 720;
    let key = s.key("mail-hour", "code");
    let items: Vec<_> = (0..749).map(|i| (expiry, format!("seed-{i}"))).collect();
    db.zadd_multiple::<_, _, _, ()>(&key, &items).await.unwrap();
    let id = Uuid::new_v4();
    Class::Code.recipient(s, address, id).await.unwrap();
    let (left, right) = tokio::join!(
        Class::Code.delivery(s, address, id),
        Class::Code.delivery(s, "two@example.invalid", Uuid::new_v4())
    );
    assert_ne!(left.is_ok(), right.is_ok());
    assert_eq!(
        db.zcard::<_, i64>(s.key("mail-day-code", address))
            .await
            .unwrap(),
        1
    );
    assert_eq!(db.zcard::<_, i64>(&key).await.unwrap(), 750);
    assert_eq!(
        db.get::<_, i64>(s.key("mail-alert", "code:hour"))
            .await
            .unwrap(),
        1
    );
    Class::Security
        .delivery(s, address, Uuid::new_v4())
        .await
        .unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn mail_change_rolled_back_does_not_charge_the_other_recipient() {
    use axum::http::{HeaderMap, HeaderValue};
    use redis::AsyncCommands;
    let f = mailbox().await;
    let (b, _) = f.enrolled_system_admin().await;
    let s = &f.state;
    let to = "next-address@example.invalid";
    let old = "previous-address@example.invalid";
    let mut h = HeaderMap::new();
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("dn7_session={}", b.cookies["dn7_session"])).unwrap(),
    );
    let mut me = s.viewer(&h).await.unwrap();
    me.email = Some(old.to_string());
    let mut db = s.redis.clone();
    let code = crate::mail::budget::Class::Code;
    for _ in 0..10 {
        code.recipient(s, old, Uuid::new_v4()).await.unwrap();
    }
    code.recipient(s, to, Uuid::new_v4()).await.unwrap();
    let queued = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM outbox WHERE kind='mail'")
            .fetch_one(&s.pool)
    };
    let before = queued().await.unwrap();
    let result = crate::mail::start_email(s, &h, &me, to).await.unwrap_err();
    assert_eq!(result.0, 429);
    assert_eq!(queued().await.unwrap(), before);
    assert_eq!(
        db.zcard::<_, i64>(s.key("mail-day-code", to))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        db.zcard::<_, i64>(s.key("mail-day-code", old))
            .await
            .unwrap(),
        10
    );
    me.email = Some("other-address@example.invalid".into());
    crate::mail::start_email(s, &h, &me, to).await.unwrap();
    assert_eq!(queued().await.unwrap(), before + 2);
    assert_eq!(
        db.zcard::<_, i64>(s.key("mail-day-code", to))
            .await
            .unwrap(),
        2
    );
    f.close().await;
}
