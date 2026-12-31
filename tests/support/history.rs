use super::*;

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn recent_and_filtered_records_are_personal_and_paginated() {
    let f = Instance::start().await;
    let _system_admin = f.system_admin().await;
    let mut user = f.browser();
    user.get("account/history?q=login", 401).await;
    let uid = user
        .post("auth/register", registration("Seabird"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();

    sqlx::query(
        "INSERT INTO audit(user_id,action,ip,detail,at)
         SELECT $1,'profile.nickname','192.0.2.'||n,
                jsonb_build_object('os','macOS','browser','Firefox','unused','hidden-field'),
                now() - n * interval '1 minute'
           FROM generate_series(1,33) AS n",
    )
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit(user_id,action,ip,at) VALUES
         ($1, 'admin.user.ban','198.51.100.1',now()),
         (10001,'login','198.51.100.2',now()),
         ($1,'login','198.51.100.3',now() - interval '91 days')",
    )
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();

    let preview = user.get("account/history?view=recent", 200).await;
    assert_eq!(preview["items"].as_array().unwrap().len(), 3);
    assert_eq!(preview["more"], true);
    let all = user.get("account/history", 200).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 30);
    assert_eq!(
        preview["items"],
        json!(&all["items"].as_array().unwrap()[..3])
    );

    let term = serde_urlencoded::to_string([("q", " 昵称 ")]).unwrap();
    let first = user.get(&format!("account/history?{term}"), 200).await;
    assert_eq!(first["items"].as_array().unwrap().len(), 30);
    assert_eq!(first["items"][0]["label"], "更新昵称");
    assert_eq!(first["items"][0]["action"], "profile.nickname");
    assert_eq!(first["items"][0]["ip"], "192.0.2.1");
    assert_eq!(first["more"], true);
    let second = user
        .get(&format!("account/history?page=2&{term}"), 200)
        .await;
    assert_eq!(second["page"], 2);
    assert_eq!(second["items"].as_array().unwrap().len(), 3);
    assert_eq!(second["items"][0]["ip"], "192.0.2.31");
    assert_eq!(second["more"], false);
    let last = user.get("account/history?q=192.0.2.33", 200).await;
    assert_eq!(last["items"], json!([second["items"][2]]));
    for term in ["FIREFOX", "macos", "profile.nickname"] {
        let rows = user.get(&format!("account/history?q={term}"), 200).await;
        assert_eq!(rows, first);
    }
    // Translated headings can augment text matches but stay inside the same user's
    // non-admin, 90-day window. The server still owns filtering and pagination.
    let localized =
        serde_urlencoded::to_string([("q", "Spitzname"), ("labels", "更新昵称")]).unwrap();
    let found = user.get(&format!("account/history?{localized}"), 200).await;
    assert_eq!(found, first);
    let hidden =
        serde_urlencoded::to_string([("q", "nomatch"), ("labels", "封禁用户,登录账号")]).unwrap();
    let found = user.get(&format!("account/history?{hidden}"), 200).await;
    assert!(
        found["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["ip"] != "198.51.100.1"
                && r["ip"] != "198.51.100.2"
                && r["ip"] != "198.51.100.3")
    );
    for term in ["198.51.100.", "hidden-field", "%25", "_"] {
        let rows = user.get(&format!("account/history?q={term}"), 200).await;
        assert_eq!(rows["items"], json!([]));
        assert_eq!(rows["more"], false);
    }
    user.get(&format!("account/history?q={}", "x".repeat(65)), 400)
        .await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn admin_scrolling_preserves_search_and_page_boundaries() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    sqlx::raw_sql(
        "INSERT INTO users(id,username,nickname,password_hash,terms,privacy)
           SELECT 11000+n,'Scroll'||n,'List test','unused','1','1' FROM generate_series(1,41) n;
         INSERT INTO audit(action,target)
           SELECT 'login.failed','scroll-test' FROM generate_series(1,41);
         INSERT INTO appeals(login,contact,reason)
           SELECT 'Scroll','test@example.invalid','list' FROM generate_series(1,41);
         INSERT INTO outbox(kind,payload,state)
           SELECT 'account.removed','{}','waiting' FROM generate_series(1,41);",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();

    for path in [
        "admin/users?q=Scroll",
        "admin/audit?view=auth&q=scroll-test",
        "admin/audit?view=security&q=scroll-test",
        "admin/appeals?view=all&q=Scroll",
        "admin/jobs?view=manual",
        "admin/jobs?view=",
    ] {
        let original = admin.get(path, 200).await;
        assert_eq!(original["items"].as_array().unwrap().len(), 30, "{path}");
        let mut rows = vec![];
        for (page, count) in [(1, 20), (2, 20), (3, 1)] {
            let data = admin
                .get(&format!("{path}&page_size=20&page={page}"), 200)
                .await;
            let items = data["items"].as_array().unwrap();
            assert_eq!(items.len(), count, "{path} page {page}");
            assert_eq!(data["page"], page);
            assert_eq!(data["more"], page < 3);
            rows.extend_from_slice(items);
        }
        assert_eq!(json!(&rows[..30]), original["items"], "{path}");
        let ids: std::collections::HashSet<_> = rows.iter().map(|row| &row["id"]).collect();
        assert_eq!(ids.len(), 41, "{path}");
    }
    f.close().await;
}

async fn search_values(admin: &mut Browser, path: &str, field: &str) -> Vec<Value> {
    admin.get(path, 200).await["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row[field].clone())
        .collect()
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn admin_search_users_literal_prefix_and_mixed_case_nickname() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    sqlx::query(
        "INSERT INTO users(id,username,nickname,email,password_hash,terms,privacy) VALUES
           (21001,'Neo_1','SkyBlue','neo@example.invalid','unused','1','1'),
           (21002,'NeoX1','海边100%',NULL,'unused','1','1')",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    for (term, expected) in [
        ("neo_1", vec![21001]),
        ("NEO_", vec![21001]),
        ("Neo", vec![21001, 21002]),
        ("eo_1", vec![]),
        ("SkyBlue", vec![21001]),
        ("yBLu", vec![21001]),
        ("%25", vec![21002]),
        ("21002", vec![21002]),
        ("NEO%40example.invalid", vec![21001]),
    ] {
        let rows = search_values(&mut admin, &format!("admin/users?q={term}"), "id").await;
        assert_eq!(json!(rows), json!(expected), "{term}");
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn admin_search_audit_matches_literal_symbols_within_view() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    sqlx::query(
        "INSERT INTO audit(action,target) VALUES
           ('login.failed','test%target'),('security.code_used','demo'),('security.codexused','demo')",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    for (filter, expected) in [
        ("auth&q=login_failed", vec![]),
        ("auth&q=%25", vec![]),
        ("auth&q=test%25target", vec!["login.failed"]),
        ("security&q=code_used", vec!["security.code_used"]),
        ("auth&q=code_used", vec![]),
    ] {
        let path = format!("admin/audit?view={filter}");
        let rows = search_values(&mut admin, &path, "action").await;
        assert_eq!(json!(rows), json!(expected), "{filter}");
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn admin_search_appeals_displayed_receipt_and_collisions() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let uid = f
        .browser()
        .post("auth/register", registration("AppealMember"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let query = format!("view=all&q={uid}");
    let open = "ea1c2345-1f44-4f28-8348-119922334455";
    let closed = "ea1c2345-1f44-4f28-8348-119922334456";
    sqlx::query(
        "INSERT INTO appeals(id,login,contact,reason,user_id,state,handled_at) VALUES
           ($1,'AppealMember','demo@example.invalid','test',$3,'pending',NULL),
           ($2,'Archived','other@example.invalid','test',NULL,'denied',now())",
    )
    .bind(Uuid::parse_str(open).unwrap())
    .bind(Uuid::parse_str(closed).unwrap())
    .bind(uid)
    .execute(&f.state.pool)
    .await
    .unwrap();
    for (filter, expected) in [
        ("q=ea1c2345", vec![open]),
        ("view=history&q=EA1C2345", vec![closed]),
        ("view=all&q=EA1c2345", vec![open, closed]),
        ("view=all&q=ea1c234", vec![]),
        (
            "view=all&q=EA1C2345-1F44-4F28-8348-119922334456",
            vec![closed],
        ),
        (query.as_str(), vec![open]),
        ("view=all&q=appealMember", vec![open]),
        ("view=all&q=10001", vec![]),
        ("view=all&q=Archive", vec![]),
    ] {
        let path = format!("admin/appeals?{filter}");
        let rows = search_values(&mut admin, &path, "id").await;
        assert_eq!(json!(rows), json!(expected), "{filter}");
    }
    f.close().await;
}
