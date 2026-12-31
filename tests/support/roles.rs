use super::*;

pub(super) async fn group(owner: &mut Browser, code: &str) -> Value {
    owner.get("admin/groups", 200).await["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["code"] == code)
        .unwrap()
        .clone()
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn builtins_and_manual_grants_do_not_override_owner_membership() {
    let f = Instance::start().await;
    let mut owner = f.owner().await;
    let admin = group(&mut owner, "admin").await;
    let id = &admin["id"];
    let path = format!("admin/groups/{}", id.as_str().unwrap());
    for role in [&admin, &group(&mut owner, "maintenance").await] {
        assert_eq!(role["builtin"], true);
        owner
            .post(
                "admin/groups",
                json!({"id":role["id"],"code":role["code"],"name":"新名称"}),
                409,
            )
            .await;
        owner
            .post("admin/groups/delete", json!({"id":role["id"]}), 409)
            .await;
    }
    assert_eq!(admin["members"], 1);
    let initial = owner.get(&path, 200).await;
    assert_eq!(initial["items"][0]["id"], 10001);
    assert_eq!(initial["items"][0]["automatic"], true);
    assert_eq!(initial["items"][0]["manual"], false);
    owner
        .post(
            "admin/groups/member",
            json!({"id":id,"user_id":10001,"remove":true}),
            409,
        )
        .await;
    let expiry = chrono::Utc::now() + chrono::Duration::hours(1);
    owner
        .post(
            "admin/groups/member",
            json!({"id":id,"user_id":10001,"expires_at":expiry}),
            409,
        )
        .await;
    owner
        .post(
            "admin/groups/member",
            json!({"id":id,"source":"manual","user_id":10001,"expires_at":expiry}),
            200,
        )
        .await;
    let both = owner.get(&path, 200).await;
    assert_eq!(both["items"].as_array().unwrap().len(), 1);
    assert_eq!(both["items"][0]["manual"], true);
    assert_eq!(both["items"][0]["automatic"], true);
    assert!(both["items"][0]["expires_at"].is_null());
    assert!(both["items"][0]["manual_expires_at"].is_string());
    owner
        .post(
            "admin/groups/member",
            json!({"id":id,"source":"manual","user_id":10001,"remove":true}),
            200,
        )
        .await;
    assert_eq!(owner.get(&path, 200).await, initial);
    let developer = group(&mut owner, "developer").await;
    assert_eq!(developer["members"], 0);
    owner
        .post(
            "admin/groups",
            json!({"id":developer["id"],"name":"工程师","code":"dev"}),
            409,
        )
        .await;
    owner
        .post(
            "admin/groups",
            json!({"id":developer["id"],"name":"工程师","code":"developer"}),
            200,
        )
        .await;
    owner
        .post("admin/groups/delete", json!({"id":developer["id"]}), 200)
        .await;
    sqlx::migrate!("./migrations")
        .run(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(
        owner.get("admin/groups", 200).await["items"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn owner_access_follows_transfer_and_expired_manual_grant() {
    let f = Instance::start().await;
    let mut owner = f.owner().await;
    let mut person = f.browser();
    let uid = person
        .post("auth/register", registration("OtherUser"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let admin = group(&mut owner, "admin").await;
    let app=owner.post("admin/apps",json!({"app_type":"internal","product":"DN7","name":"管理员工具","groups":[admin["id"]],
        "enabled":true,"policy":"any","home":"https://app.example.org/","callbacks":["https://app.example.org/end"]}),200).await;
    let cid = app["id"].as_str().unwrap();
    let client = f.state.client(cid).await.unwrap();
    assert!(f.state.admits(&client, 10001).await.unwrap());
    assert!(!f.state.admits(&client, uid).await.unwrap());
    owner
        .post(
            "admin/groups/member",
            json!({"id":admin["id"],"source":"manual","user_id":10001}),
            200,
        )
        .await;
    sqlx::query(
        "UPDATE memberships SET manual_expires_at=now()-interval '1 second' WHERE user_id=10001",
    )
    .execute(&f.state.pool)
    .await
    .unwrap();
    let preview = owner.get("admin/users/transfer", 200).await;
    assert_eq!(preview["manual"], false);
    assert_eq!(preview["apps"][0]["id"], cid);
    assert!(f.state.admits(&client, 10001).await.unwrap());
    sqlx::query("INSERT INTO grants(user_id,client_id) VALUES(10001,$1),($2,$1)")
        .bind(cid)
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET owner=false WHERE id=10001")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET owner=true,totp='fixture' WHERE id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!f.state.admits(&client, 10001).await.unwrap());
    assert!(f.state.admits(&client, uid).await.unwrap());
    let notified: Vec<i64> = sqlx::query_scalar(
        "SELECT user_id FROM outbox WHERE kind='access.changed' AND client_id=$1 ORDER BY user_id",
    )
    .bind(cid)
    .fetch_all(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(notified, vec![10001, uid]);
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET owner=false WHERE id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET owner=true WHERE id=10001")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!f.state.admits(&client, uid).await.unwrap());
    assert!(f.state.admits(&client, 10001).await.unwrap());
    let retained: bool = sqlx::query_scalar("SELECT automatic AND manual AND manual_expires_at<=now() AND expires_at IS NULL FROM memberships WHERE user_id=10001")
        .fetch_one(&f.state.pool).await.unwrap();
    assert!(retained);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn upgrade_keeps_links_skips_custom_roles_and_stops_on_reserved_names() {
    let f = Instance::start().await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::raw_sql("CREATE SCHEMA previous; SET LOCAL search_path TO previous;")
        .execute(&mut *tx)
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for migration in migrations.iter().filter(|m| m.version < 14) {
        sqlx::raw_sql(&migration.sql)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    sqlx::raw_sql("UPDATE roles SET name='旧管理员' WHERE code='admin';
        INSERT INTO roles(code,name) VALUES('custom','管理员'), ('developer','旧开发组'), ('help','用户支持');
        INSERT INTO users(id,username,nickname,password_hash,terms,privacy,owner,totp)
            VALUES(10001,'first','初任','fixture','1','1',false,NULL),(10555,'current','现任','fixture','1','1',true,'fixture');
        INSERT INTO clients(id,product,name,environment,secret_hash,home,callbacks,app_type)
            VALUES ('legacy','test','old','production','fixture','https://service.example.org',ARRAY['https://service.example.org/callback'],'internal');
        INSERT INTO client_roles SELECT 'legacy',id FROM roles WHERE code IN ('admin','developer');
        INSERT INTO memberships(role_id,user_id,expires_at) SELECT id,10555,now()+interval '1 day' FROM roles WHERE code='admin';
        SAVEPOINT pre_conflict;").execute(&mut *tx).await.unwrap();
    let ddl = &migrations.iter().find(|m| m.version == 14).unwrap().sql;
    let err = sqlx::raw_sql(ddl).execute(&mut *tx).await.unwrap_err();
    assert!(err.to_string().contains("管理员"));
    sqlx::raw_sql(
        "ROLLBACK TO SAVEPOINT pre_conflict; UPDATE roles SET name='已有组' WHERE code='custom';",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::raw_sql(ddl).execute(&mut *tx).await.unwrap();
    let checks:bool=sqlx::query_scalar("SELECT
        (SELECT count(*)=2 FROM client_roles) AND
        (SELECT name='旧开发组' AND NOT builtin FROM roles WHERE code='developer') AND
        NOT EXISTS(SELECT FROM roles WHERE code='support') AND
        (SELECT count(*)=2 FROM audit WHERE action='admin.group.skipped' AND detail ? 'reason') AND
        (SELECT count(*)=1 FROM memberships) AND
        (SELECT automatic AND manual AND manual_expires_at=now()+interval '1 day' AND expires_at IS NULL
          FROM memberships m JOIN roles r ON m.role_id=r.id JOIN client_roles cr ON cr.role_id=r.id
          WHERE m.user_id=10555 AND r.code='admin' AND r.name='管理员')").fetch_one(&mut *tx).await.unwrap();
    assert!(checks);
    sqlx::query("SAVEPOINT auto_grant")
        .execute(&mut *tx)
        .await
        .unwrap();
    let blocked = sqlx::query("DELETE FROM memberships WHERE automatic")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(blocked.as_database_error().unwrap().is_check_violation());
    sqlx::raw_sql(
        "ROLLBACK TO SAVEPOINT auto_grant;
        UPDATE users SET owner=false WHERE id=10555;
        UPDATE users SET owner=true,totp='fixture' WHERE id=10001;
        UPDATE users SET owner=false WHERE id=10001;
        UPDATE users SET owner=true WHERE id=10555;",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let restored: bool = sqlx::query_scalar("SELECT count(*)=1 AND bool_and(automatic AND manual AND manual_expires_at=now()+interval '1 day' AND user_id=10555) FROM memberships")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(restored);
    tx.rollback().await.unwrap();
    f.close().await;
}
