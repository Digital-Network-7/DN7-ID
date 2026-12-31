use super::*;

async fn staff(f: &Instance) -> (Browser, i64) {
    let mut operator = f.browser();
    let id = operator
        .post("auth/register", registration("OperatorOne"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let ticket = operator
        .post("account/totp/start", json!({"password":PASSWORD}), 200)
        .await;
    let otp = totp_rs::TOTP::from_url(ticket["uri"].as_str().unwrap()).unwrap();
    operator
        .post(
            "account/totp/finish",
            json!({"ticket":ticket["ticket"],"otp":otp.generate_current().unwrap()}),
            200,
        )
        .await;
    operator.get("admin/overview", 403).await;
    sqlx::query("INSERT INTO memberships(role_id,user_id) SELECT id,$1 FROM roles WHERE builtin AND name='DN7-ID 管理员'")
        .bind(id).execute(&f.state.pool).await.unwrap();
    (operator, id)
}

async fn member(f: &Instance) -> (Browser, i64) {
    let mut user = f.browser();
    let id = user
        .post("auth/register", registration("ValleySky"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    (user, id)
}

const CHANGE: &str = "admin/users/change";

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn operator_only_sees_ordinary_accounts_and_sanitized_events() {
    let f = Instance::start().await;
    let mut system = f.system_admin().await;
    let (mut operator, who) = staff(&f).await;
    let (_, id) = member(&f).await;
    let dashboard = operator.get("admin/overview", 200).await;
    for key in ["apps", "failed_jobs", "manual_jobs", "sessions"] {
        assert!(dashboard.get(key).is_none(), "{key}");
    }
    for key in ["users", "today", "active"] {
        assert_eq!(dashboard[key], 1, "{key}");
    }
    assert_eq!(dashboard["trend"].as_array().unwrap().len(), 14);
    for path in [
        "admin/groups",
        "admin/apps",
        "admin/jobs",
        "admin/settings",
        "admin/risk",
    ] {
        operator.get(path, 403).await;
    }
    operator
        .post("admin/reveal", json!({"id":id,"kind":"email"}), 403)
        .await;
    sqlx::query("UPDATE users SET email='valley@example.invalid' WHERE id=$1")
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let users = operator
        .get("admin/users?cursor=start&page_size=20", 200)
        .await;
    assert_eq!(users["items"].as_array().unwrap().len(), 1);
    assert_eq!(users["items"][0]["id"], id);
    assert_eq!(
        operator
            .get("admin/users?q=valley@example.invalid", 200)
            .await["items"],
        json!([])
    );
    let detail = operator.get(&format!("admin/users/{id}"), 200).await;
    assert_eq!(detail["user"]["email"], "v***@***");
    assert!(detail["user"]["last_login"].is_string());
    assert!(detail["user"].get("groups").is_none());
    assert!(system.get(&format!("admin/users/{id}"), 200).await["user"]["groups"].is_array());
    for blocked in [10001, who] {
        operator.get(&format!("admin/users/{blocked}"), 404).await;
        operator
            .post(
                CHANGE,
                json!({"id":blocked,"action":"exit","reason":"unit"}),
                404,
            )
            .await;
        operator
            .post("admin/reset", json!({"id":blocked,"reason":"unit"}), 404)
            .await;
    }
    sqlx::query("INSERT INTO audit(user_id,action,target,ip,detail)
     VALUES ($1,'authorization','ExampleApp','198.51.100.42','{\"app\":\"ExampleApp\"}'),
            ($1,'security.login_check','ExampleApp','2001:db8:abcd:1111::2','{\"user\":\"Protected\"}'),
            (10001,'security.totp',NULL,NULL,'{}'),(10001,'admin.settings',NULL,NULL,'{}')")
        .bind(id).execute(&f.state.pool).await.unwrap();
    for view in ["auth", "security"] {
        let rows = operator.get(&format!("admin/audit?view={view}"), 200).await;
        let items = rows["items"].as_array().unwrap();
        assert!(!items.is_empty());
        assert!(items.iter().all(|r| r["user_id"] == id));
        for hidden in [
            "ExampleApp",
            "198.51.100.42",
            "2001:db8:abcd:1111::2",
            "Protected",
        ] {
            assert!(!rows.to_string().contains(hidden));
        }
        assert_eq!(
            operator
                .get(&format!("admin/audit?view={view}&q=ExampleApp"), 200)
                .await["items"],
            json!([])
        );
    }
    operator.get("admin/audit", 403).await;
    assert_eq!(
        operator.get("admin/audit?view=admin", 200).await["items"],
        json!([])
    );
    sqlx::query("UPDATE memberships SET expires_at=now()-interval '1 minute' WHERE user_id=$1")
        .bind(who)
        .execute(&f.state.pool)
        .await
        .unwrap();
    operator.get("admin/users", 403).await;
    assert_eq!(operator.get("session", 200).await["user"]["id"], who);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn operator_moderation_requires_reasons_and_preserves_other_bans() {
    let f = Instance::start().await;
    let mut system = f.system_admin().await;
    let (mut operator, who) = staff(&f).await;
    let (mut person, id) = member(&f).await;
    let mut peer = f.browser();
    peer.post(
        "auth/login",
        json!({"login":"ValleySky","password":PASSWORD}),
        200,
    )
    .await;
    let detail = operator.get(&format!("admin/users/{id}"), 200).await;
    let sessions = detail["user"]["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert!(
        sessions
            .iter()
            .all(|r| r["id"].is_string() && r.get("ip").is_none() && r.get("sid").is_none())
    );
    let other = system.get("account/devices", 200).await;
    operator
        .post(
            CHANGE,
            json!({"id":id,"action":"exit","sid":other["items"][0]["id"],"reason":"test"}),
            404,
        )
        .await;
    operator
        .post(
            CHANGE,
            json!({"id":id,"action":"exit","sid":sessions[0]["id"],"reason":"test"}),
            200,
        )
        .await;
    assert_ne!(
        person.get("session", 200).await["user"].is_null(),
        peer.get("session", 200).await["user"].is_null()
    );
    operator
        .post(
            CHANGE,
            json!({"id":id,"action":"rename","nickname":"No","reason":"test"}),
            403,
        )
        .await;
    for action in ["exit", "reset_avatar", "reset_nickname", "ban", "unban"] {
        operator
            .post(CHANGE, json!({"id":id,"action":action,"reason":" "}), 400)
            .await;
    }
    operator
        .post(
            CHANGE,
            json!({"id":id,"action":"reset_nickname","reason":"rule"}),
            200,
        )
        .await;
    operator
        .post(
            CHANGE,
            json!({"id":id,"action":"reset_avatar","reason":"rule"}),
            200,
        )
        .await;
    let updated = operator.get(&format!("admin/users/{id}"), 200).await;
    assert_eq!(updated["user"]["nickname"], format!("用户{id}"));
    let tomorrow = chrono::Utc::now() + chrono::Duration::days(1);
    for until in [None, Some(tomorrow + chrono::Duration::days(30))] {
        operator
            .post(
                CHANGE,
                json!({"id":id,"action":"ban","reason":"test","until":until}),
                400,
            )
            .await;
    }
    let ban = json!({"id":id,"action":"ban","reason":"fraud","until":tomorrow});
    let unban = json!({"id":id,"action":"unban","reason":"resolved"});
    operator.post(CHANGE, ban.clone(), 200).await;
    assert_eq!(
        operator.get(&format!("admin/users/{id}"), 200).await["user"]["can_unban"],
        true
    );
    operator.post(CHANGE, unban.clone(), 200).await;
    system
        .post(
            CHANGE,
            json!({"id":id,"action":"ban","reason":"review"}),
            200,
        )
        .await;
    assert_eq!(
        operator.get(&format!("admin/users/{id}"), 200).await["user"]["can_unban"],
        false
    );
    operator.post(CHANGE, ban, 403).await;
    operator.post(CHANGE, unban, 403).await;
    let log = operator.get("admin/audit?view=admin", 200).await;
    assert_eq!(log["items"].as_array().unwrap().len(), 5);
    assert!(
        log["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["user_id"] == who && row["detail"]["reason"].is_string())
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn operator_can_lift_only_challenge_cooldowns() {
    let f = Instance::start().await;
    let _system = f.system_admin().await;
    let (mut operator, _) = staff(&f).await;
    for reason in ["quota", "cooldown"] {
        let id:Uuid=sqlx::query_scalar("INSERT INTO risk_events(action,device,platform,reason,result,until_at)
        VALUES('register','admin-event','test',$1,'blocked',now()+interval '5 minutes') RETURNING id")
          .bind(reason).fetch_one(&f.state.pool).await.unwrap();
        operator
            .post("admin/risk/release", json!({"id":id}), 400)
            .await;
        operator
            .post(
                "admin/risk/release",
                json!({"id":id,"reason":"checked"}),
                if reason == "quota" { 403 } else { 200 },
            )
            .await;
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM risk_exceptions")
            .fetch_one(&f.state.pool)
            .await
            .unwrap(),
        0
    );
    let events = operator.get("admin/risk/events?view=blocked", 200).await;
    assert_eq!(events["items"].as_array().unwrap().len(), 2);
    assert!(
        events["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["released"].is_null() == (row["reason"] == "quota"))
    );
    f.close().await;
}
