use super::*;

async fn register(owner: &mut Browser, pool: &PgPool, name: &str, internal: bool) -> Value {
    let mut form = json!({
        "name":name,"product":"DN7","app_type":if internal {"internal"} else {"authorized"},
        "home":"https://app.example.org/","callbacks":["https://app.example.org/login"],
        "enabled":true,"policy":"any",
        "groups":[roles::group(owner,"admin").await["id"],roles::group(owner,"operator").await["id"]]
    });
    if internal {
        form["webhook"] = json!("https://app.example.org/events");
    }
    form["id"] = owner.post("admin/apps", form.clone(), 200).await["id"].clone();
    sqlx::query("INSERT INTO grants(client_id,user_id) VALUES($1,10001)")
        .bind(form["id"].as_str().unwrap())
        .execute(pool)
        .await
        .unwrap();
    form
}

async fn save(owner: &mut Browser, form: &Value) {
    let mut data = form.clone();
    data["preview"] = owner.post("admin/apps/preview", form.clone(), 200).await["preview"].clone();
    owner.post("admin/apps", data, 200).await;
}

async fn events(pool: &PgPool) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT jsonb_build_array(client_id,user_id,state) FROM outbox
        WHERE kind='access.changed' ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn role_versions(pool: &PgPool, id: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT xmin::text FROM client_roles WHERE client_id=$1 ORDER BY role_id")
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn unrelated_edits_and_equivalent_groups_preserve_access() {
    let f = Instance::start().await;
    let mut owner = f.owner().await;
    let pool = &f.state.pool;
    let mut form = register(&mut owner, pool, "tools", true).await;
    let id = form["id"].as_str().unwrap().to_owned();
    let initial = role_versions(pool, &id).await;
    sqlx::query("WITH linked AS (
            INSERT INTO app_sessions(sid,client_id) SELECT sid,$1 FROM sessions WHERE user_id=10001 RETURNING sid
        ) INSERT INTO access_tokens(digest,sid,client_id,scopes,expires_at)
            SELECT 'fixture',sid,$1,'{}',now()+interval '1 hour' FROM linked")
        .bind(&id).execute(pool).await.unwrap();

    save(&mut owner, &form).await;
    form["groups"] = json!([form["groups"][1], form["groups"][0], form["groups"][1]]);
    form["name"] = json!("工具箱");
    form["icon"] = json!("https://app.example.org/icon.png");
    form["description"] = json!("更新工具说明");
    form["webhook"] = json!("https://app.example.org/new-events");
    save(&mut owner, &form).await;
    let counts = "SELECT (SELECT count(*) FROM access_tokens),(SELECT count(*) FROM app_sessions)";
    let before = sqlx::query_as::<_, (i64, i64)>(counts)
        .fetch_one(pool)
        .await
        .unwrap();
    form["callbacks"] = json!(["https://app.example.org/new-login"]);
    save(&mut owner, &form).await;
    let after = sqlx::query_as::<_, (i64, i64)>(counts)
        .fetch_one(pool)
        .await
        .unwrap();
    let final_versions = role_versions(pool, &id).await;
    let notices = events(pool).await;
    f.close().await;
    assert_eq!(before, (1, 1));
    assert_eq!(after, (0, 0));
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(initial.len(), 2);
    assert_eq!(final_versions, initial);
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn access_rule_edits_notify_only_current_internal_grants() {
    let f = Instance::start().await;
    let mut owner = f.owner().await;
    let pool = &f.state.pool;
    let mut form = register(&mut owner, pool, "tools", true).await;
    let id = form["id"].clone();
    let _other = register(&mut owner, pool, "other", true).await;
    let mut authorized = register(&mut owner, pool, "public", false).await;
    let revoked = f
        .browser()
        .post("auth/register", registration("RevokedUser"), 200)
        .await;
    sqlx::query("INSERT INTO grants(client_id,user_id,revoked_at) VALUES($1,$2,now())")
        .bind(id.as_str().unwrap())
        .bind(revoked["user"]["id"].as_i64().unwrap())
        .execute(pool)
        .await
        .unwrap();

    form["policy"] = json!("all");
    save(&mut owner, &form).await;
    form["groups"] = json!([form["groups"][0]]);
    save(&mut owner, &form).await;
    form["enabled"] = json!(false);
    save(&mut owner, &form).await;
    save(&mut owner, &form).await;
    form["enabled"] = json!(true);
    save(&mut owner, &form).await;
    authorized["policy"] = json!("open");
    save(&mut owner, &authorized).await;
    let notices = events(pool).await;
    f.close().await;
    assert_eq!(
        notices,
        vec![
            json!([id, 10001, "queued"]),
            json!([id, 10001, "queued"]),
            json!([id, 10001, "waiting"]),
            json!([id, 10001, "queued"])
        ]
    );
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn pause_and_resume_notify_once_per_transition() {
    let f = Instance::start().await;
    let mut owner = f.owner().await;
    let pool = &f.state.pool;
    let form = register(&mut owner, pool, "tools", true).await;
    let id = &form["id"];
    for action in ["pause", "pause", "resume", "resume"] {
        owner
            .post("admin/apps/change", json!({"id":id,"action":action}), 200)
            .await;
    }
    let notices = events(pool).await;
    f.close().await;
    assert_eq!(
        notices,
        vec![json!([id, 10001, "waiting"]), json!([id, 10001, "queued"])]
    );
}
