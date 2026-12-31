use super::*;

async fn start(b: &mut Browser, action: &str) -> Value {
    b.post("auth/verify/start", json!({"action":action}), 200)
        .await
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn alternative_challenges_have_a_separate_device_budget() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    sqlx::query("UPDATE platform SET risk=risk || '{\"click\":1,\"puzzle\":2,\"block\":10,\"methods\":[\"slide\"]}'::jsonb")
        .execute(&f.state.pool).await.unwrap();
    let mut b = f.browser();
    start(&mut b, "login").await;
    let mut step = start(&mut b, "login").await;
    for expected in ["audio", "slide", "audio", "slide", "audio", "slide"] {
        step = b
            .post(
                "auth/verify/solve",
                json!({"ticket":step["ticket"],"action":"login","alternative":true}),
                200,
            )
            .await;
        assert_eq!(step["method"], expected);
    }
    b.post(
        "auth/verify/solve",
        json!({"ticket":step["ticket"],"action":"login","alternative":true}),
        429,
    )
    .await;
    let mut peer = f.browser();
    let mut other = start(&mut peer, "login").await;
    // This device has its own six switches, but the network has only four left.
    for expected in [200, 200, 200, 200, 429] {
        other = peer
            .post(
                "auth/verify/solve",
                json!({"ticket":other["ticket"],"action":"login","alternative":true}),
                expected,
            )
            .await;
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn verify_action_and_quota() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut b = f.browser();
    let proof = start(&mut b, "forgot").await;
    assert_eq!(proof["stage"], "passed");
    let mut reg = registration("ProtectedA");
    reg["human_ticket"] = proof["ticket"].clone();
    b.call("POST", "/api/v1/auth/register", reg.clone(), 400)
        .await;
    let ok = start(&mut b, "register").await;
    reg["human_ticket"] = ok["ticket"].clone();
    let mut foreign = f.browser();
    foreign
        .call("POST", "/api/v1/auth/register", reg.clone(), 400)
        .await;
    let proof = start(&mut b, "register").await;
    reg["human_ticket"] = proof["ticket"].clone();
    b.call("POST", "/api/v1/auth/register", reg.clone(), 200)
        .await;
    b.post("auth/logout", json!({}), 200).await;
    b.call("POST", "/api/v1/auth/register", reg, 400).await;
    b.post("auth/register", registration("ProtectedB"), 200)
        .await;
    b.post("auth/logout", json!({}), 200).await;
    let mut new_browser = f.browser();
    let linked = start(&mut new_browser, "register").await;
    assert_eq!(linked["stage"], "challenge");
    let third = start(&mut b, "register").await;
    assert_eq!(third["stage"], "challenge");
    assert_eq!(third["email_required"], true);
    assert!(third.get("answer").is_none());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM registration_hits")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(n, 2);
    b.get("admin/risk", 401).await;
    let settings = admin.get("admin/risk", 200).await;
    assert_eq!(settings["policy"]["limit"], 3);
    sqlx::query("INSERT INTO registration_hits(device,cohort) SELECT device,cohort FROM registration_hits LIMIT 1")
        .execute(&f.state.pool).await.unwrap();
    let blocked = b
        .post("auth/verify/start", json!({"action":"register"}), 429)
        .await;
    assert_eq!(
        blocked["message"],
        "当前环境存在异常，暂时无法完成注册，请稍后再试。"
    );
    let log = admin.get("admin/risk/events", 200).await;
    let event = &log["items"][0];
    assert_eq!(event["reason"], "quota");
    assert!(event.get("device").is_none());
    admin
        .post(
            "admin/risk/release",
            json!({"id":event["id"],"reason":"测试"}),
            200,
        )
        .await;
    admin
        .post(
            "admin/risk/release",
            json!({"id":event["id"],"reason":"测试"}),
            409,
        )
        .await;
    assert_eq!(start(&mut b, "register").await["stage"], "challenge");
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn codes_once_and_history() {
    let f = Instance::start().await;
    let _ = f.system_admin().await;
    let mut b = f.browser();
    let user = b
        .post("auth/register", registration("OrchidBird"), 200)
        .await;
    let uid = user["user"]["id"].as_i64().unwrap();
    let item = b
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let otp = totp_rs::TOTP::from_url(item["uri"].as_str().unwrap())
        .unwrap()
        .generate_current()
        .unwrap();
    let result = b
        .post(
            "account/totp/finish",
            json!({"ticket":item["ticket"],"otp":otp}),
            200,
        )
        .await;
    let codes = result["codes"].as_array().unwrap();
    assert_eq!(codes.len(), 10);
    assert_eq!(b.get("account/codes", 200).await["remaining"], 10);
    b.post("auth/logout", json!({}), 200).await;
    for status in [200, 401] {
        let login = b
            .post(
                "auth/login",
                json!({"login":"OrchidBird","password":PASSWORD}),
                200,
            )
            .await;
        b.post(
            "auth/second",
            json!({"ticket":login["ticket"],"recovery_code":codes[0]}),
            status,
        )
        .await;
        if status == 200 {
            assert_eq!(b.get("account/codes", 200).await["remaining"], 9);
            b.post("auth/logout", json!({}), 200).await;
        }
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id=$1")
        .bind(uid)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(n, 9);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn retiring_a_password_bounds_and_clears_history() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut b = f.browser();
    let id = b
        .post("auth/register", registration("HillIsland"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let mut current = PASSWORD.to_string();
    for i in 0..6 {
        let next = format!("Hilltop foxes {i}");
        b.post(
            "account/password",
            json!({"password":current,"new_password":next,"confirm":next}),
            200,
        )
        .await;
        b.post(
            "auth/login",
            json!({"login":"HillIsland","password":next}),
            200,
        )
        .await;
        current = next;
    }
    let count = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM account_history WHERE user_id=$1 AND kind='password'",
        )
        .bind(id)
        .fetch_one(&f.state.pool)
        .await
        .unwrap()
    };
    assert_eq!(count().await, 5);
    sqlx::query("UPDATE account_history SET at=now()-interval '366 days' WHERE user_id=$1 AND kind='password'").bind(id).execute(&f.state.pool).await.unwrap();
    dn7_id::jobs::clean(&f.state).await.unwrap();
    assert_eq!(count().await, 0);
    b.post(
        "account/password",
        json!({"password":current,"new_password":PASSWORD,"confirm":PASSWORD}),
        200,
    )
    .await;
    b.post(
        "auth/login",
        json!({"login":"HillIsland","password":PASSWORD}),
        200,
    )
    .await;
    assert_eq!(count().await, 1);
    b.post(
        "account/exit",
        json!({"target":"compromised","confirm":true}),
        400,
    )
    .await;
    assert_eq!(count().await, 1);
    b.post(
        "account/exit",
        json!({"target":"compromised","confirm":true,"password":PASSWORD}),
        200,
    )
    .await;
    assert_eq!(count().await, 0);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn risk_controls_enforce_thresholds_and_release_cooldown() {
    let f = Instance::start().await;
    let (mut system_admin, otp) = f.enrolled_system_admin().await;
    let policy =
        json!({"limit":3,"days":30,"click":2,"puzzle":4,"block":7,"retries":2,"methods":["slide"]});
    let mut invalid = policy.clone();
    invalid["block"] = json!(2);
    system_admin
        .post("admin/risk", json!({"policy":invalid}), 400)
        .await;
    let auth = otp.generate(chrono::Utc::now().timestamp() as u64 + 30);
    system_admin
        .post(
            "admin/risk",
            json!({"password":PASSWORD,"otp":auth,"policy":policy}),
            200,
        )
        .await;
    assert_eq!(system_admin.get("admin/risk", 200).await["policy"], policy);
    let mut b = f.browser();
    assert_eq!(start(&mut b, "login").await["stage"], "passed");
    let click = start(&mut b, "login").await;
    assert_eq!(click["stage"], "click");
    let hit = b
        .post(
            "auth/verify/solve",
            json!({"ticket":click["ticket"],"action":"login"}),
            200,
        )
        .await;
    assert_eq!(hit["stage"], "passed");
    start(&mut b, "forgot").await;
    let challenge = start(&mut b, "login").await;
    assert_eq!(challenge["method"], "slide");
    let retry = b
        .post(
            "auth/verify/solve",
            json!({"ticket":challenge["ticket"],"action":"login","answer":-1}),
            200,
        )
        .await;
    assert_eq!(retry["retry"], true);
    b.post(
        "auth/verify/solve",
        json!({"ticket":retry["ticket"],"action":"login","answer":-1}),
        429,
    )
    .await;
    b.post("auth/verify/start", json!({"action":"login"}), 429)
        .await;
    let mut peer = f.browser();
    let cooldown = peer
        .post("auth/verify/start", json!({"action":"login"}), 429)
        .await;
    assert_eq!(cooldown["error"], "environment");
    let events = system_admin
        .get("admin/risk/events?view=blocked", 200)
        .await;
    let id = &events["items"][0]["id"];
    assert_eq!(events["items"][0]["reason"], "cooldown");
    system_admin
        .post("admin/risk/release", json!({"id":id,"reason":"测试"}), 200)
        .await;
    // Releasing the cooldown keeps the existing device counter. The shared
    // network now escalates instead of blocking a peer at the device threshold.
    for _ in 5..=7 {
        assert_eq!(start(&mut b, "login").await["method"], "slide");
    }
    b.post("auth/verify/start", json!({"action":"login"}), 429)
        .await;
    let events = system_admin
        .get("admin/risk/events?view=blocked", 200)
        .await;
    assert_eq!(events["items"][0]["reason"], "network");
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn regenerating_codes_replaces_the_entire_set() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut b = f.browser();
    b.post("auth/register", registration("Somerset"), 200).await;
    let setup = b
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let authenticator = totp_rs::TOTP::from_url(setup["uri"].as_str().unwrap()).unwrap();
    let issued = b
        .post(
            "account/totp/finish",
            json!({"ticket":setup["ticket"],"otp":authenticator.generate_current().unwrap()}),
            200,
        )
        .await;
    let proof = authenticator.generate(chrono::Utc::now().timestamp() as u64 + 30);
    let replacement = b
        .post(
            "account/codes",
            json!({"password":PASSWORD,"otp":proof}),
            200,
        )
        .await;
    assert_ne!(issued["codes"], replacement["codes"]);
    assert_eq!(replacement["codes"].as_array().unwrap().len(), 10);
    b.post("auth/logout", json!({}), 200).await;
    for (data, status) in [(issued, 401), (replacement, 200)] {
        let challenge = b
            .post(
                "auth/login",
                json!({"login":"Somerset","password":PASSWORD}),
                200,
            )
            .await;
        b.post(
            "auth/second",
            json!({"ticket":challenge["ticket"],"recovery_code":data["codes"][0]}),
            status,
        )
        .await;
    }
    assert_eq!(b.get("account/codes", 200).await["remaining"], 9);
    f.close().await;
}
