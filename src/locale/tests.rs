use super::*;

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn browser_locale_has_no_override_endpoint_and_notices_keep_their_queued_language() {
    let f = mailbox().await;
    let (mut system_admin, _) = f.enrolled_system_admin().await;
    let mut other = f.browser();
    let path = "account/preferences";
    other.get(path, 404).await;
    system_admin.get(path, 404).await;
    system_admin
        .post(
            path,
            json!({"language":"fr","timezone":"Pacific/Honolulu"}),
            404,
        )
        .await;
    other.cookies = system_admin.cookies.clone();
    other.language = "ja";
    other.timezone = "Pacific/Kiritimati";
    // Old overrides may still be on disk after upgrading.
    sqlx::query("UPDATE users SET language='de',timezone='Pacific/Honolulu' WHERE id=10001")
        .execute(&f.state.pool)
        .await
        .unwrap();
    system_admin.language = "fr";
    let session = system_admin.get("session", 200).await;
    for key in ["language", "timezone", "last_language"] {
        assert!(session["user"].get(key).is_none());
    }
    sqlx::raw_sql(
        "UPDATE users SET email='demo@example.invalid' WHERE id=10001;
        INSERT INTO audit(user_id,action) VALUES (10001,'security.passkey_added')",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    other.get("session", 200).await;
    sqlx::query("INSERT INTO audit(user_id,action) VALUES (10001,'security.passkey_removed')")
        .execute(&f.state.pool)
        .await
        .unwrap();
    let languages = sqlx::query_as::<_, (String, String)>(
        "SELECT payload, language FROM outbox WHERE kind='notice' ORDER BY payload",
    )
    .fetch_all(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(
        languages,
        vec![
            ("security.passkey_added".into(), "fr".into()),
            ("security.passkey_removed".into(), "ja".into())
        ]
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn statistics_follow_browser_calendar_day_without_moving_audit_times() {
    let f = mailbox().await;
    let (mut system_admin, _) = f.enrolled_system_admin().await;
    // One second apart at Honolulu midnight, both on the same UTC date.
    let date = sqlx::query_scalar::<_, String>(
        "INSERT INTO audit(user_id,action,at)
        SELECT 10001,'login',((now() AT TIME ZONE 'UTC')::date - 6 + t) AT TIME ZONE 'UTC'
        FROM (VALUES (time '09:59:59'),(time '10:00:00')) x(t)
        RETURNING (at AT TIME ZONE 'UTC')::date::text",
    )
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    let count = |data: &Value| {
        data["trend"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["date"] == date)
            .unwrap()["count"]
            .as_i64()
            .unwrap()
    };
    sqlx::query("UPDATE users SET timezone='Pacific/Honolulu' WHERE id=10001")
        .execute(&f.state.pool)
        .await
        .unwrap();
    system_admin.timezone = "UTC";
    assert_eq!(count(&system_admin.get("admin/overview", 200).await), 2);
    system_admin.timezone = "Pacific/Kiritimati";
    let first = system_admin.get("admin/overview", 200).await;
    let utc_plus_14 = sqlx::query_scalar::<_, String>(
        "SELECT (now() AT TIME ZONE 'Pacific/Kiritimati')::date::text",
    )
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(first["trend"][13]["date"], utc_plus_14);
    system_admin.timezone = "Mars/Olympus";
    assert_eq!(count(&system_admin.get("admin/overview", 200).await), 2);
    system_admin.timezone = "Pacific/Honolulu";
    let second = system_admin.get("admin/overview", 200).await;
    assert_eq!(first["trend"][12]["date"], second["trend"][13]["date"]);
    assert_eq!(count(&second), 1);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn codes_follow_the_browser_and_security_mail_uses_the_last_authenticated_browser() {
    let f = mailbox().await;
    f.enrolled_system_admin().await;
    let mut user = f.browser();
    user.language = "ja";
    let email = "locale@example.invalid";
    let mut data = registration("LocaleDemo");
    data["email"] = json!(email);
    let registered = user.post("auth/register", data, 200).await;
    let uid = registered["user"]["id"].as_i64().unwrap();
    let initial = pending(&f.state, uid, email, "DN7 ID · メールアドレスの確認コード").await;
    user.post(
        "account/email/finish",
        json!({"ticket":registered["verify_email"]["ticket"],"code":digits(&initial)}),
        200,
    )
    .await;
    user.language = "fr";
    user.get("session", 200).await;
    user.post("auth/logout", json!({}), 200).await;
    sqlx::query(
        "INSERT INTO audit(user_id,action) SELECT $1,'login.failed' FROM generate_series(1,3)",
    )
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();
    user.language = "ko";
    let check = user
        .post(
            "auth/login",
            json!({"login":email,"password":PASSWORD}),
            200,
        )
        .await;
    assert_eq!(check["status"], "mail_check");
    let verify = pending(&f.state, uid, email, "DN7 ID · 로그인 인증 코드").await;
    assert_eq!(digits(&verify).len(), 6);
    let lang = sqlx::query_scalar::<_,String>("SELECT language FROM outbox WHERE kind='notice' AND payload='security.login_check' AND user_id=$1")
        .bind(uid).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(lang, "fr");
    user.post("auth/forgot", json!({"login":email}), 200).await;
    let reset = pending(
        &f.state,
        uid,
        email,
        "DN7 ID · Réinitialisez votre mot de passe",
    )
    .await;
    assert!(reset.contains("#ticket="));
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn pre_upgrade_account_uses_request_only_as_a_transient_fallback() {
    let f = mailbox().await;
    f.enrolled_system_admin().await;
    sqlx::query("UPDATE users SET email='old@example.invalid',language=NULL,last_language=NULL WHERE id=10001")
        .execute(&f.state.pool).await.unwrap();
    let mut guest = f.browser();
    guest.language = "de";
    guest
        .post(
            "auth/login",
            json!({"login":"10001","password":"invalid"}),
            401,
        )
        .await;
    sqlx::query("INSERT INTO audit(user_id,action) VALUES(10001,'security.totp')")
        .execute(&f.state.pool)
        .await
        .unwrap();
    let languages=sqlx::query_scalar::<_,String>("SELECT o.language FROM outbox o JOIN users u ON u.id=o.user_id
        WHERE o.kind='notice' AND u.last_language IS NULL AND u.language IS NULL ORDER BY o.payload")
        .fetch_all(&f.state.pool).await.unwrap();
    assert_eq!(languages, ["de", "en"]);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn appeal_keeps_initial_language_without_altering_the_account() {
    let f = mailbox().await;
    let (mut system_admin, _) = f.enrolled_system_admin().await;
    system_admin.language = "de";
    system_admin.get("session", 200).await;
    let mut client = f.browser();
    client.language = "es";
    let email = "claim@example.invalid";
    let proof = client
        .post(
            "auth/appeal/start",
            json!({"login":"10001","contact":email}),
            200,
        )
        .await;
    let text = pending(
        &f.state,
        0,
        email,
        "DN7 ID · Código para el correo de recuperación",
    )
    .await;
    client.language = "ru";
    let draft = client
        .post(
            "auth/appeal/confirm",
            json!({"email_ticket":proof["email_ticket"],"email_code":digits(&text)}),
            200,
        )
        .await;
    let check = client
        .post(
            "auth/appeal/evidence",
            json!({"ticket":draft["ticket"]}),
            200,
        )
        .await;
    let case = client
        .post(
            "auth/appeal",
            json!({"ticket":check["ticket"],"apps":[],"reason":"No puedo acceder a mi cuenta."}),
            200,
        )
        .await;
    sqlx::query("UPDATE appeals SET due=now()")
        .execute(&f.state.pool)
        .await
        .unwrap();
    crate::jobs::clean(&f.state).await.unwrap();
    let text = pending(&f.state, 0, email, "DN7 ID · Resultado de la solicitud").await;
    assert!(text.contains(case["id"].as_str().unwrap()));
    let remembered: String = sqlx::query_scalar("SELECT last_language FROM users WHERE id=10001")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(remembered, "de");
    f.close().await;
}
