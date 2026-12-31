use super::*;

pub(super) async fn unlock(admin: &mut Browser, otp: &totp_rs::TOTP) {
    let code = otp.generate(chrono::Utc::now().timestamp() as u64 + 30);
    admin
        .post("admin/verify", json!({"password":PASSWORD,"otp":code}), 200)
        .await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn sensitive_operations_have_a_separate_fixed_session_window() {
    let f = Instance::start().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    let mut person = f.browser();
    let id = person
        .post("auth/register", registration("VerifyAdmin"), 200)
        .await["user"]["id"]
        .clone();
    person.post("admin/verify", json!({}), 403).await;
    let group = roles::create(&mut admin, "编辑").await;
    let member = json!({"id":group["id"],"user_id":id});
    let app = json!({"app_type":"internal","service_key":"console","name":"Console",
        "home":"https://app.example.org/","callbacks":["https://app.example.org/login"],
        "enabled":true,"policy":"open"});
    let reveal = json!({"id":id,"kind":"email"});
    let settings = json!({"reserved":["root"],"challenge_after":4});
    let review = json!({"password":PASSWORD,"otp":passkey_tests::fresh_otp(&f,10001,&otp).await});
    admin
        .post("admin/appeals/unlock", review.clone(), 200)
        .await;
    for (path, body) in [
        ("admin/apps", app.clone()),
        (
            "admin/apps/change",
            json!({"action":"rotate","id":"pending"}),
        ),
        (
            "admin/apps/debug",
            json!({"action":"reveal","id":"pending"}),
        ),
        ("admin/reveal", reveal.clone()),
        ("admin/reveal", json!({"id":1,"kind":"ip"})),
        ("admin/settings", settings.clone()),
        ("admin/jobs/run", json!({})),
        (
            "admin/jobs/resolve",
            json!({"id":Uuid::new_v4(),"result":"deleted","confirm":true}),
        ),
        ("admin/groups/member", member.clone()),
        ("admin/groups/delete", json!({"id":group["id"]})),
    ] {
        let err = admin.post(path, body, 401).await;
        assert_eq!(err["error"], "admin_verification_required");
    }
    assert_eq!(
        admin.get("admin/apps", 200).await["items"][0]["builtin"],
        true
    );
    admin
        .post("admin/verify", json!({"password":PASSWORD}), 401)
        .await;
    assert_eq!(
        admin.post("admin/verify", review, 401).await["reason"],
        "otp_used"
    );
    let verify = json!({"password":PASSWORD,"otp":passkey_tests::fresh_otp(&f,10001,&otp).await});
    let now = chrono::Utc::now().timestamp();
    let result = admin.post("admin/verify", verify, 200).await;
    let until = result["unlocked_until"].as_i64().unwrap();
    assert!((now + 300..=chrono::Utc::now().timestamp() + 300).contains(&until));
    let client = admin.post("admin/apps", app, 200).await;
    let rotate = json!({"action":"rotate","id":client["id"]});
    assert!(admin.post("admin/apps/change", rotate.clone(), 200).await["secret"].is_string());
    admin.post("admin/settings", settings, 200).await;
    admin.post("admin/reveal", reveal.clone(), 200).await;
    admin.post("admin/groups/member", member, 200).await;
    let builtin = roles::administrator(&mut admin).await;
    admin
        .post(
            "admin/groups/member",
            json!({"id":builtin["id"],"user_id":id,"reason":"change"}),
            401,
        )
        .await;
    let mut second = f.browser();
    let login = second
        .post(
            "auth/login",
            json!({"login":"AdminDemo","password":PASSWORD}),
            200,
        )
        .await;
    second
        .post(
            "auth/second",
            json!({"ticket":login["ticket"],"otp":passkey_tests::fresh_otp(&f,10001,&otp).await}),
            200,
        )
        .await;
    second.post("admin/reveal", reveal.clone(), 401).await;
    let original = admin.device;
    admin.device = "Changed device";
    admin.post("admin/reveal", reveal.clone(), 401).await;
    admin.device = original;
    let deadline: i64 = sqlx::query_scalar("UPDATE sessions SET admin_until=admin_until-interval '240 seconds' WHERE admin_until IS NOT NULL RETURNING floor(extract(epoch FROM admin_until))::bigint")
        .fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(deadline, until - 240);
    admin.post("admin/reveal", reveal.clone(), 200).await;
    sqlx::query("UPDATE sessions SET admin_until=admin_until-interval '61 seconds' WHERE admin_until IS NOT NULL")
        .execute(&f.state.pool).await.unwrap();
    admin.post("admin/apps/change", rotate, 401).await;
    admin.post("admin/reveal", reveal, 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn verification_follows_the_credential_revision_and_risk_epoch() {
    let f = Instance::start().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    let body = json!({"id":10001,"kind":"email"});
    for change in [
        "UPDATE users SET auth_version=auth_version+1 WHERE id=10001",
        "UPDATE sessions SET proof_epoch=proof_epoch+1,proof_restricted=true WHERE user_id=10001",
    ] {
        let proof =
            json!({"password":PASSWORD,"otp":passkey_tests::fresh_otp(&f,10001,&otp).await});
        admin.post("admin/verify", proof, 200).await;
        admin.post("admin/reveal", body.clone(), 200).await;
        let profile = admin.get("session", 200).await;
        assert!(profile["user"].get("admin_context").is_none());
        assert!(profile["user"].get("admin_until").is_none());
        sqlx::query(change).execute(&f.state.pool).await.unwrap();
        admin.post("admin/reveal", body.clone(), 401).await;
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn migration_keeps_ordinary_keys_and_ends_only_exempt_admin_sessions() {
    let f = Instance::start().await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::raw_sql("CREATE SCHEMA old_keys; SET LOCAL search_path TO old_keys;")
        .execute(&mut *tx)
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for m in migrations.iter().filter(|m| m.version < 28) {
        sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
    }
    sqlx::raw_sql(
        "INSERT INTO users(id,username,nickname,password_hash,terms,privacy,system_admin,totp)
         VALUES(10001,'SystemOne','system','fixture','1','1',true,'fixture'),
               (10101,'OperatorOne','operator','fixture','1','1',false,'fixture'),
               (10102,'OrdinaryOne','ordinary','fixture','1','1',false,'fixture');
         INSERT INTO memberships(role_id,user_id)
         SELECT id,10101 FROM roles WHERE builtin AND name='DN7-ID 管理员';
         INSERT INTO passkeys(user_id,credential,data,label,skip_second)
         SELECT id,id::text,'{}','fixture',true FROM users;
         INSERT INTO sessions(sid,user_id,device,remembered,ip,browser,os,expires_at,passkey_id,passkey_skipped)
         SELECT k.user_id::text||v.skip::text,k.user_id,v.skip::text,true,'127.0.0.1','test','test',
            now()+interval '1 hour',k.id,v.skip FROM passkeys k CROSS JOIN (VALUES(true),(false)) v(skip);"
    ).execute(&mut *tx).await.unwrap();
    let migration = migrations.iter().find(|m| m.version == 28).unwrap();
    sqlx::raw_sql(&migration.sql)
        .execute(&mut *tx)
        .await
        .unwrap();
    let valid: bool = sqlx::query_scalar(
        "SELECT (SELECT count(*)=3 AND bool_and(skip_second=(user_id=10102)) FROM passkeys)
         AND (SELECT count(*)=4 AND bool_and(NOT passkey_skipped OR user_id=10102) FROM sessions)
         AND (SELECT array_agg(user_id ORDER BY user_id)=ARRAY[10001,10101]::bigint[]
              FROM audit WHERE action='security.passkey_disabled')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(valid);
    tx.rollback().await.unwrap();
    f.close().await;
}
