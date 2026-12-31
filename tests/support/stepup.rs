const CHECK: &str = "account/verify/start";
const PROVE: &str = "account/verify/finish";
const CHALLENGE: &str = "account/verify/passkey";

async fn needs(b: &mut Browser, action: &str, target: &str) -> bool {
    b.post(CHECK, json!({"action":action,"target":target}), 200)
        .await["required"]
        .as_bool()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn stepup_fixed_window_and_proof_levels() {
    let f = Instance::start().await;
    let (mut b, otp) = f.enrolled_system_admin().await;
    let name = json!({"action":"username","target":"NewAdmin"});
    let methods = b.post(CHECK, name.clone(), 200).await;
    assert!(
        methods["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("otp"))
    );
    let code = fresh_otp(&f, 10001, &otp).await;
    let proof = b
        .post(
            PROVE,
            json!({"action":"username","target":"NewAdmin","method":"otp","otp":code}),
            200,
        )
        .await;
    assert!(!needs(&mut b, "username", "NewAdmin").await);
    assert!(needs(&mut b, "email", "user@example.com").await);
    b.post(
        PROVE,
        json!({"action":"email","target":"user@example.com","method":"otp","otp":code}),
        400,
    )
    .await;
    b.post(
        "account/username",
        json!({"username":"NewAdmin","verification":proof["verification"]}),
        200,
    )
    .await;
    let pw = json!({"action":"codes","method":"password_otp","password":PASSWORD,"otp":fresh_otp(&f,10001,&otp).await});
    let p = b.post(PROVE, pw.clone(), 200).await;
    assert!(!needs(&mut b, "email", "user@example.com").await);
    for action in ["totp", "totp_remove", "codes", "password", "passkey_add"] {
        assert!(needs(&mut b, action, "").await);
    }
    assert_eq!(b.post(PROVE, pw, 401).await["reason"], "otp_used");
    let data = json!({"verification":p["verification"]});
    let generated = b.post("account/codes", data.clone(), 200).await;
    assert_eq!(generated["codes"].as_array().unwrap().len(), 10);
    b.post("account/codes", data, 400).await;
    b.post("account/codes", json!({}), 400).await;
    assert!(!needs(&mut b, "email", "user@example.com").await);
    sqlx::query("UPDATE sessions SET verified_at=now()-interval '15 minutes',strong_at=now()-interval '15 minutes' WHERE user_id=10001").execute(&f.state.pool).await.unwrap();
    b.post("session/activity", json!({}), 200).await;
    assert!(needs(&mut b, "username", "NewAdmin").await);
    assert!(needs(&mut b, "email", "user@example.com").await);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn stepup_distinguishes_login_from_recovery_and_other_sessions() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut b = f.browser();
    let id = b
        .post("auth/register", registration("MapleSeed"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let (otp, codes) = enrol(&mut b).await;
    let mut other = f.browser();
    let login = json!({"login":"MapleSeed","password":PASSWORD});
    let t = other.post("auth/login", login.clone(), 200).await;
    other
        .post(
            "auth/second",
            json!({"ticket":t["ticket"],"otp":fresh_otp(&f,id,&otp).await}),
            200,
        )
        .await;
    assert!(!needs(&mut other, "username", "SeedMaple").await);
    assert!(!needs(&mut other, "email", "test@example.com").await);
    assert!(needs(&mut other, "password", "").await);
    assert!(needs(&mut b, "username", "SeedMaple").await);
    let mut recovered = f.browser();
    let t = recovered.post("auth/login", login, 200).await;
    recovered
        .post(
            "auth/second",
            json!({"ticket":t["ticket"],"recovery_code":codes[0]}),
            200,
        )
        .await;
    assert!(needs(&mut recovered, "email", "test@example.com").await);
    let proof=other.post(PROVE,json!({"action":"passkey_add","method":"password_otp","password":PASSWORD,"otp":fresh_otp(&f,id,&otp).await}),200).await;
    b.post("account/passkeys/start", proof, 400).await;
    other.device = "Another Browser";
    assert!(needs(&mut other, "email", "test@example.com").await);
    f.close().await;
}

impl Device {
    async fn confirm(&mut self, b: &mut Browser, action: &str, target: &str) -> Value {
        let start = b
            .post(CHALLENGE, json!({"action":action,"target":target}), 200)
            .await;
        assert_eq!(
            start["options"]["publicKey"]["userVerification"],
            "required"
        );
        let response = self
            .token
            .do_authentication(
                url::Url::parse(ORIGIN).unwrap(),
                serde_json::from_value(start["options"].clone()).unwrap(),
            )
            .unwrap();
        json!({"action":action,"target":target,"method":"passkey","ticket":start["ticket"],"credential":response})
    }
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn stepup_passkey_approval_is_scoped_and_single_use() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut b = f.browser();
    b.post("auth/register", registration("SkyVault"), 200).await;
    let mut first = Device::add(&mut b, "Laptop", json!({"password":PASSWORD})).await;
    let remove = json!({"action":"passkey_remove","target":first.id});
    assert_eq!(
        b.post(CHECK, remove.clone(), 200).await["methods"],
        json!(["password"])
    );
    b.post(CHALLENGE, remove.clone(), 400).await;
    b.post(
        "account/passkeys/update",
        json!({"id":first.id,"label":"Desktop"}),
        200,
    )
    .await;
    let a = first.confirm(&mut b, "passkey_add", "").await;
    let p = b.post(PROVE, a.clone(), 200).await;
    b.post(PROVE, a, 400).await;
    let mut second = Device::add(&mut b, "Tablet", p).await;
    assert!(needs(&mut b, "username", "SkyPool").await);
    let _ = enrol(&mut b).await;
    let target = first.id.as_str().unwrap();
    let challenge = b.post(CHALLENGE, remove, 200).await;
    let allowed = challenge["options"]["publicKey"]["allowCredentials"]
        .as_array()
        .unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["id"], second.credential);
    let a = second.confirm(&mut b, "passkey_enable", target).await;
    let p = b.post(PROVE, a, 200).await;
    b.post(
        "account/passkeys/update",
        json!({"id":second.id,"skip_second":true,"verification":p["verification"]}),
        400,
    )
    .await;
    let a = second.confirm(&mut b, "passkey_enable", target).await;
    let p = b.post(PROVE, a, 200).await;
    b.post(
        "account/passkeys/update",
        json!({"id":first.id,"skip_second":true,"verification":p["verification"]}),
        200,
    )
    .await;
    let mut skipped = f.browser();
    assert_eq!(first.login(&mut skipped).await["status"], "ok");
    assert!(needs(&mut skipped, "email", "test@example.com").await);
    let result = skipped
        .post(
            "account/passkeys/update",
            json!({"id":first.id,"skip_second":false}),
            200,
        )
        .await;
    assert_eq!(result["signed_out"], true);
    let a = second
        .confirm(&mut b, "passkey_remove", first.id.as_str().unwrap())
        .await;
    let p = b.post(PROVE, a, 200).await;
    b.post(
        "account/passkeys/remove",
        json!({"id":first.id,"verification":p["verification"]}),
        200,
    )
    .await;
    let a = second.confirm(&mut b, "password", "").await;
    let p = b.post(PROVE, a, 200).await;
    b.post(
        "account/password",
        json!({"new_password":PASSWORD,"confirm":PASSWORD,"verification":p["verification"]}),
        400,
    )
    .await;
    let a = second.confirm(&mut b, "password", "").await;
    let p = b.post(PROVE, a, 200).await;
    let next = "Azure Window 2027";
    b.post(
        "account/password",
        json!({"new_password":next,"confirm":next,"verification":p["verification"]}),
        200,
    )
    .await;
    assert!(b.get("session", 200).await["user"].is_null());
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn password_gate_uses_resolved_id_before_checking_the_primary_factor() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};

    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut person = f.browser();
    let registered = person
        .post("auth/register", registration("DawnCloud"), 200)
        .await;
    let id = registered["user"]["id"].as_i64().unwrap();
    sqlx::query("UPDATE users SET email='dawn@example.invalid' WHERE id=$1")
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let mut cache = redis::Client::open(f.state.cfg.redis.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let subject = URL_SAFE_NO_PAD.encode(Sha256::digest(format!("user:{id}")));
    redis::cmd("SETEX")
        .arg(format!("{}:fail:{subject}", f.database))
        .arg(60)
        .arg(3)
        .query_async::<()>(&mut cache)
        .await
        .unwrap();
    for login in [
        "DawnCloud".to_owned(),
        "dawn@example.invalid".to_owned(),
        format!("0{id}"),
        format!("+{id}"),
    ] {
        let mut returning = f.browser();
        let check = returning
            .post(
                "auth/login",
                json!({"login":login,"password":PASSWORD}),
                400,
            )
            .await;
        assert_eq!(check["error"], "human_required");
        assert!(returning.get("session", 200).await["user"].is_null());
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn stepup_risk_cancels_setup_and_reusable_checks() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut b = f.browser();
    let id = b
        .post("auth/register", registration("RainGarden"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let p = b
        .post(
            PROVE,
            json!({"action":"totp","method":"password","password":PASSWORD}),
            200,
        )
        .await;
    let seed = b.post("account/totp/start", p, 200).await;
    let otp = totp_rs::TOTP::from_url(seed["uri"].as_str().unwrap()).unwrap();
    let key = b
        .post(
            PROVE,
            json!({"action":"passkey_add","method":"password","password":PASSWORD}),
            200,
        )
        .await;
    assert!(!needs(&mut b, "totp", "").await);
    let mut tab = f.browser();
    tab.cookies = b.cookies.clone();
    assert!(!needs(&mut tab, "totp", "").await);
    assert!(needs(&mut tab, "passkey_add", "").await);
    sqlx::query(
        "INSERT INTO audit(action,user_id) SELECT 'login.failed',$1 FROM generate_series(1,3)",
    )
    .bind(id)
    .execute(&f.state.pool)
    .await
    .unwrap();
    // This account never enrolled a second factor. A valid sign-in
    // after recent failures must still require fresh sensitive approvals.
    let mut returning = f.browser();
    let result = returning
        .post(
            "auth/login",
            json!({"login":"RainGarden","password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(result["status"], "ok");
    assert_eq!(result["user"]["id"], id);
    assert!(needs(&mut returning, "totp", "").await);
    assert!(needs(&mut tab, "totp", "").await);
    b.post("account/passkeys/start", key, 400).await;
    b.post(
        "account/totp/finish",
        json!({"ticket":seed["ticket"],"otp":otp.generate_current().unwrap()}),
        400,
    )
    .await;
    assert_eq!(b.get("session", 200).await["user"]["totp_enabled"], false);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn stepup_only_one_tab_can_use_a_fresh_approval() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut b = f.browser();
    b.post("auth/register", registration("SkyRibbon"), 200)
        .await;
    let mut tab = f.browser();
    tab.cookies = b.cookies.clone();
    let proof = b
        .post(
            PROVE,
            json!({"action":"passkey_add","method":"password","password":PASSWORD}),
            200,
        )
        .await;
    let path = "/api/v1/account/passkeys/start";
    let ((a, _), (b, _)) = tokio::join!(
        b.request("POST", path, proof.clone()),
        tab.request("POST", path, proof)
    );
    let mut results = [a.as_u16(), b.as_u16()];
    results.sort();
    assert_eq!(results, [200, 400]);
    let proof = tab
        .post(
            PROVE,
            json!({"action":"passkey_add","method":"password","password":PASSWORD}),
            200,
        )
        .await;
    tab.post(
        "account/delete",
        json!({"confirm":true,"verification":proof["verification"]}),
        400,
    )
    .await;
    tab.post("account/delete", json!({"confirm":true}), 400)
        .await;
    f.close().await;
}
