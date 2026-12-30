use super::*;

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn recent_and_filtered_records_are_personal_and_paginated() {
    let f = Instance::start().await;
    let _owner = f.owner().await;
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
    for term in ["198.51.100.", "hidden-field", "%25", "_"] {
        let rows = user.get(&format!("account/history?q={term}"), 200).await;
        assert_eq!(rows["items"], json!([]));
        assert_eq!(rows["more"], false);
    }
    user.get(&format!("account/history?q={}", "x".repeat(65)), 400)
        .await;
    f.close().await;
}
