use super::*;

fn next(page: &Value) -> &str {
    assert_eq!(page["more"], true);
    page["next_cursor"]
        .as_str()
        .expect("continuation for next batch")
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn history_keeps_its_position_if_activity_arrives_between_reads() {
    let f = Instance::start().await;
    let mut user = f.system_admin().await;
    sqlx::query(
        "INSERT INTO audit(user_id,action,at,detail)
         SELECT 10001,'profile.nickname',now()-interval '1 minute',
                jsonb_build_object('browser','CursorTest'||n) FROM generate_series(1,31) n",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    let first = user
        .get("account/history?q=CursorTest&cursor=start", 200)
        .await;
    assert_eq!(first["items"].as_array().unwrap().len(), 30);
    assert_eq!(first["items"][29]["detail"]["browser"], "CursorTest2");
    assert!(first["items"][0].get("id").is_none());
    sqlx::query(
        "INSERT INTO audit(user_id,action,detail)
         VALUES(10001,'profile.nickname',jsonb_build_object('browser','CursorTest32'))",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    let cursor = next(&first);
    let url = format!("account/history?q=CursorTest&page=2&cursor={cursor}");
    let second = user.get(&url, 200).await;
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert_eq!(second["items"][0]["detail"]["browser"], "CursorTest1");
    assert_eq!(second["more"], false);
    assert!(second["next_cursor"].is_null());
    assert_eq!(user.get(&url, 200).await["items"], second["items"]);
    user.get(&format!("account/history?q=Other&cursor={cursor}"), 400)
        .await;
    user.get("account/history?cursor=not-a-position", 400).await;
    assert_eq!(
        user.get("account/history?q=CursorTest", 200).await["items"][0]["detail"]["browser"],
        "CursorTest32"
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn completed_tasks_do_not_hide_the_next_pending_task() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    sqlx::query(
        "INSERT INTO outbox(kind,payload,state,created_at)
         SELECT 'account.removed',json_build_object('client_id','demo','subject',n::text)::text,
               'waiting',now()-(22-n)*interval '1 minute' FROM generate_series(1,21) n",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    let path = "admin/jobs?view=manual&page_size=20";
    let first = admin.get(&format!("{path}&cursor=start"), 200).await;
    assert_eq!(first["items"][19]["subject"], "20");
    // Completing the actual boundary row in another tab must also be safe.
    for i in [0, 19] {
        admin
            .post(
                "admin/jobs/resolve",
                json!({"id":first["items"][i]["id"],"result":"no_data","confirm":true}),
                200,
            )
            .await;
    }
    let cursor = next(&first);
    let last = admin
        .get(&format!("{path}&page=2&cursor={cursor}"), 200)
        .await;
    assert_eq!(last["items"].as_array().unwrap().len(), 1);
    assert_eq!(last["items"][0]["subject"], "21");
    assert_eq!(last["more"], false);
    admin
        .get(&format!("admin/jobs?page_size=20&cursor={cursor}"), 400)
        .await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn same_time_rows_and_appeal_priority_match_the_existing_order() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    sqlx::raw_sql(
        "INSERT INTO users(id,username,nickname,password_hash,terms,privacy)
           SELECT 21000+n,'Stream'||n,'list','dummy','1','1' FROM generate_series(1,41) n;
         INSERT INTO audit(action,target)
           SELECT 'login.failed','stream' FROM generate_series(1,41);
         INSERT INTO appeals(login,contact,reason,state)
           SELECT 'Stream','test@example.invalid','list',
             CASE WHEN n<=20 THEN 'disputed' WHEN n<=40 THEN 'pending' ELSE 'supplement' END
             FROM generate_series(1,41) n;
         INSERT INTO outbox(kind,payload,state)
           SELECT 'account.removed','{}','waiting' FROM generate_series(1,41);",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    for path in [
        "admin/users?q=Stream",
        "admin/audit?view=auth&q=stream",
        "admin/audit?view=security&q=stream",
        "admin/appeals?view=all&q=Stream",
        "admin/jobs?view=manual",
        "admin/jobs?view=",
    ] {
        let mut legacy = vec![];
        for page in [1, 2] {
            let old = admin.get(&format!("{path}&page={page}"), 200).await;
            assert!(old.get("next_cursor").is_none());
            legacy.extend_from_slice(old["items"].as_array().unwrap());
        }
        assert_eq!(legacy.len(), 41);
        let mut suffix = String::from("&cursor=start");
        for (page, chunk) in legacy.chunks(20).enumerate() {
            let url = format!("{path}&page_size=20&page={}{suffix}", page + 1);
            let result = admin.get(&url, 200).await;
            assert_eq!(result["items"], json!(chunk), "{path} batch {}", page + 1);
            if page < 2 {
                suffix = format!("&cursor={}", next(&result));
            } else {
                assert_eq!(result["more"], false);
                assert!(result["next_cursor"].is_null());
            }
        }
    }
    f.close().await;
}
