use super::*;

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn upgrade_removes_only_original_unused_groups() {
    let f = Instance::start().await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::raw_sql(
        "CREATE SCHEMA before_uuid; SET LOCAL search_path TO before_uuid;
        CREATE TABLE _sqlx_migrations(version bigint,success boolean,installed_on timestamptz);
        INSERT INTO _sqlx_migrations VALUES(14,true,now());",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for m in migrations.iter().filter(|m| m.version < 23) {
        sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
    }
    sqlx::raw_sql("INSERT INTO users(id,username,nickname,password_hash,terms,privacy,owner,totp)
        VALUES(10001,'first','初任','fixture','1','1',true,'fixture');
        INSERT INTO memberships(role_id,user_id) SELECT id,10001 FROM roles WHERE code='maintenance';
        INSERT INTO clients(id,product,name,secret_hash,home,callbacks,app_type,sector)
            VALUES ('legacy','test','old','fixture','https://service.example.org',ARRAY['https://service.example.org/callback'],'authorized','service.example.org');
        INSERT INTO client_roles SELECT 'legacy',id FROM roles WHERE code='operator';
        UPDATE roles SET name='新名称' WHERE code='developer';
        DELETE FROM roles WHERE code='tester';
        INSERT INTO roles(code,name,created_at) VALUES('tester','内测用户',now()+interval '1 minute');
        CREATE TEMP TABLE expected AS SELECT id,code,name FROM roles WHERE code<>'support';")
        .execute(&mut *tx).await.unwrap();
    let migration = migrations.iter().find(|m| m.version == 23).unwrap();
    sqlx::raw_sql(&migration.sql)
        .execute(&mut *tx)
        .await
        .unwrap();
    let preserved: bool = sqlx::query_scalar(
        "SELECT
        NOT EXISTS (SELECT FROM expected FULL JOIN roles USING(id,code,name)
                    WHERE expected.id IS NULL OR roles.id IS NULL)
        AND (SELECT count(*)=1 AND bool_and(code='admin') FROM roles WHERE builtin)
        AND (SELECT count(*)=2 FROM memberships)
        AND (SELECT count(*)=1 FROM client_roles)
        AND (SELECT dn7_effective_groups(10001)->1->>'code'='maintenance')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(preserved);

    let migration = migrations.iter().find(|m| m.version == 24).unwrap();
    sqlx::raw_sql(&migration.sql)
        .execute(&mut *tx)
        .await
        .unwrap();
    let uuid_only: bool = sqlx::query_scalar(
        "SELECT
        NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='roles'::regclass
                    AND attname='code' AND NOT attisdropped)
        AND NOT EXISTS (SELECT FROM expected FULL JOIN roles USING(id,name)
                        WHERE expected.id IS NULL OR roles.id IS NULL)
        AND (SELECT id FROM roles WHERE builtin)=(SELECT id FROM expected WHERE code='admin')
        AND (SELECT role_id FROM client_roles WHERE client_id='legacy')=
            (SELECT id FROM expected WHERE code='operator')
        AND dn7_effective_groups(10001)=(
            SELECT jsonb_agg(jsonb_build_object('id',id,'name',name) ORDER BY id)
            FROM expected WHERE code IN ('admin','maintenance'))",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(uuid_only);

    // An overlapping manual deadline must not resurface when a system administrator is removed.
    sqlx::raw_sql(
        "UPDATE memberships SET manual=true,manual_expires_at=now()+interval '2 hours';
         INSERT INTO users(id,username,nickname,password_hash,terms,privacy,owner,totp)
             VALUES(10555,'next','接任者','fixture','1','1',false,'fixture');
         INSERT INTO memberships(role_id,user_id,manual_expires_at)
             SELECT id,10555,now()+interval '1 hour' FROM roles WHERE builtin;",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let migration = migrations.iter().find(|m| m.version == 25).unwrap();
    sqlx::raw_sql(&migration.sql)
        .execute(&mut *tx)
        .await
        .unwrap();
    let deadline: bool = sqlx::query_scalar(
        "SELECT expires_at=now()+interval '1 hour' FROM memberships WHERE user_id=10555",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(deadline);
    sqlx::raw_sql(
        "UPDATE users SET owner=false WHERE id=10001;
         UPDATE users SET owner=true WHERE id=10555;",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let kept: bool = sqlx::query_scalar(
        "SELECT count(*)=3
            AND count(*) FILTER (WHERE r.builtin AND m.expires_at IS NULL)=2
            AND count(*) FILTER (WHERE NOT r.builtin AND m.user_id=10001 AND m.expires_at=now()+interval '2 hours')=1
         FROM memberships m JOIN roles r ON r.id=m.role_id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(kept);

    // DN7 ID administrators cannot be inferred from a legacy application group.
    let migration = migrations.iter().find(|m| m.version == 26).unwrap();
    sqlx::raw_sql(&migration.sql)
        .execute(&mut *tx)
        .await
        .unwrap();
    let kept: bool = sqlx::query_scalar(
        "SELECT
         (SELECT count(*)=2 FROM roles WHERE builtin)
         AND NOT dn7_protected(10001) AND dn7_protected(10555)
         AND NOT dn7_operator(10001) AND NOT dn7_operator(10555)
         AND (SELECT count(*)=2 FROM memberships m JOIN roles r ON r.id=m.role_id
              JOIN expected e ON e.id=r.id WHERE e.code='admin' AND NOT r.builtin)
         AND (SELECT count(*)=1 FROM memberships m JOIN roles r ON r.id=m.role_id
              WHERE r.builtin AND r.name='系统管理员' AND m.user_id=10555 AND m.expires_at IS NULL)
         AND (SELECT role_id FROM client_roles WHERE client_id='legacy')=
             (SELECT id FROM expected WHERE code='operator')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(kept);
    for migration in migrations.iter().filter(|m| m.version > 26) {
        sqlx::raw_sql(&migration.sql)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let protected: bool = sqlx::query_scalar(
        "SELECT (SELECT system_admin AND dn7_protected(id) FROM users WHERE id=10555)
         AND (SELECT NOT system_admin AND NOT dn7_protected(id) FROM users WHERE id=10001)
         AND NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='users'::regclass
                        AND attname='owner' AND NOT attisdropped)",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(protected);
    sqlx::raw_sql(
        "UPDATE users SET system_admin=true WHERE id=10001;
         UPDATE users SET system_admin=false WHERE id=10555;",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let members: Vec<i64> = sqlx::query_scalar(
        "SELECT m.user_id FROM memberships m JOIN roles r ON r.id=m.role_id
         WHERE r.builtin AND r.name='系统管理员' AND m.expires_at IS NULL",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(members, [10001]);
    tx.rollback().await.unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn uuid_groups_are_server_assigned_and_have_no_editable_alias() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let before = admin.get("admin/groups", 200).await;
    assert_eq!(before["items"].as_array().unwrap().len(), 2);
    assert_eq!(before["items"][0]["name"], "系统管理员");
    assert_eq!(before["items"][1]["name"], "DN7-ID 管理员");
    assert_eq!(before["items"][1]["builtin"], true);
    assert_eq!(before["items"][1]["members"], 0);
    for group in before["items"].as_array().unwrap() {
        admin
            .post(
                "admin/groups",
                json!({"id":group["id"],"name":"只能查看"}),
                409,
            )
            .await;
        admin
            .post("admin/groups/delete", json!({"id":group["id"]}), 409)
            .await;
    }
    assert_eq!(before["items"][0]["builtin"], true);
    assert!(before["items"][0].get("code").is_none());

    let item = admin
        .post("admin/groups", json!({"name":"设计组"}), 200)
        .await;
    let id = item["id"].clone();
    Uuid::parse_str(id.as_str().unwrap()).unwrap();
    let renamed = admin
        .post("admin/groups", json!({"name":"设计团队","id":id}), 200)
        .await;
    assert_eq!(renamed["id"], id);
    admin
        .post("admin/groups", json!({"id":null,"name":"意外新增"}), 400)
        .await;
    admin
        .post(
            "admin/groups",
            json!({"id":Uuid::new_v4(),"name":"伪造组"}),
            409,
        )
        .await;
    let after = admin.get("admin/groups", 200).await;
    assert_eq!(after["items"].as_array().unwrap().len(), 3);
    assert_eq!(after["items"][2]["name"], "设计团队");
    assert!(after["items"][2].get("code").is_none());
    admin
        .post("admin/groups/delete", json!({"id":id}), 200)
        .await;
    let next = admin
        .post(
            "admin/groups",
            json!({"name":"设计团队","code":"admin"}),
            200,
        )
        .await;
    assert_ne!(id, next["id"]);
    assert_eq!(
        admin.get("admin/groups", 200).await["items"][2]["builtin"],
        false
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn overview_only_shows_the_latest_non_login_event() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    sqlx::query("INSERT INTO audit(action) VALUES('test.earlier'),('test.latest'),('login')")
        .execute(&f.state.pool)
        .await
        .unwrap();
    let data = admin.get("admin/overview", 200).await;
    assert_eq!(data["recent"].as_array().unwrap().len(), 1);
    assert_eq!(data["recent"][0]["action"], "test.latest");
    f.close().await;
}

pub(super) async fn administrator(system_admin: &mut Browser) -> Value {
    system_admin.get("admin/groups", 200).await["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["builtin"] == true)
        .unwrap()
        .clone()
}

pub(super) async fn create(system_admin: &mut Browser, name: &str) -> Value {
    system_admin
        .post("admin/groups", json!({"name":name}), 200)
        .await
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn the_last_system_admin_is_protected_and_can_still_manage_custom_roles() {
    let f = Instance::start().await;
    let mut system_admin = f.system_admin().await;
    let admin = administrator(&mut system_admin).await;
    let id = &admin["id"];
    let path = format!("admin/groups/{}", id.as_str().unwrap());
    assert_eq!(admin["builtin"], true);
    system_admin
        .post("admin/groups", json!({"id":id,"name":"新名称"}), 409)
        .await;
    system_admin
        .post("admin/groups/delete", json!({"id":id}), 409)
        .await;
    assert_eq!(admin["members"], 1);
    let initial = system_admin.get(&path, 200).await;
    assert_eq!(initial["items"][0]["id"], 10001);
    let current = &initial["items"][0];
    assert_eq!(current["locked"], true);
    assert!(current["expires_at"].is_null());
    for key in ["automatic", "manual", "manual_expires_at"] {
        assert!(current.get(key).is_none());
    }

    for sql in [
        "DELETE FROM memberships WHERE user_id=10001",
        "UPDATE memberships SET expires_at=now()+interval '1 hour' WHERE user_id=10001",
        "UPDATE users SET system_admin=false WHERE id=10001",
        "UPDATE users SET banned_until=now()+interval '1 hour' WHERE id=10001",
        "UPDATE users SET removed_at=now() WHERE id=10001",
        "UPDATE users SET totp=NULL WHERE id=10001",
        "DELETE FROM users WHERE id=10001",
    ] {
        let blocked = sqlx::query(sql).execute(&f.state.pool).await.unwrap_err();
        assert!(
            blocked.as_database_error().unwrap().is_check_violation(),
            "{sql}"
        );
    }
    assert_eq!(system_admin.get(&path, 200).await, initial);
    let developer = create(&mut system_admin, "开发人员").await;
    let expiry = chrono::Utc::now() + chrono::Duration::hours(1);
    system_admin
        .post(
            "admin/groups/member",
            json!({"id":developer["id"],"user_id":10001,"expires_at":expiry}),
            200,
        )
        .await;
    let other = system_admin
        .get(
            &format!("admin/groups/{}", developer["id"].as_str().unwrap()),
            200,
        )
        .await;
    assert_eq!(other["items"][0]["locked"], false);
    system_admin
        .post(
            "admin/groups/member",
            json!({"id":developer["id"],"user_id":10001,"remove":true}),
            200,
        )
        .await;
    system_admin
        .post(
            "admin/groups",
            json!({"id":developer["id"],"name":"工程师"}),
            200,
        )
        .await;
    system_admin
        .post("admin/groups/delete", json!({"id":developer["id"]}), 200)
        .await;
    sqlx::migrate!("./migrations")
        .run(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(
        system_admin.get("admin/groups", 200).await["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn simultaneous_admin_removal_leaves_one_system_admin_and_both_keep_custom_roles() {
    let f = Instance::start().await;
    let mut system_admin = f.system_admin().await;
    let custom = create(&mut system_admin, "项目成员").await;
    let mut person = f.browser();
    let uid = person
        .post("auth/register", registration("OtherUser"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    sqlx::query("INSERT INTO memberships(role_id,user_id) VALUES($1,$2),($1,10001)")
        .bind(Uuid::parse_str(custom["id"].as_str().unwrap()).unwrap())
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    let app=system_admin.post("admin/apps",json!({"app_type":"internal","service_key":"roles","name":"管理员工具",
        "enabled":true,"policy":"open","home":"https://app.example.org/","callbacks":["https://app.example.org/end"]}),200).await;
    let cid = app["id"].as_str().unwrap();
    sqlx::query("INSERT INTO grants(user_id,client_id) VALUES(10001,$1),($2,$1)")
        .bind(cid)
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET system_admin=true,totp='fixture' WHERE id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();

    let leave = |id: i64| {
        sqlx::query("UPDATE users SET system_admin=false WHERE id=$1")
            .bind(id)
            .execute(&f.state.pool)
    };
    let (a, b) = tokio::join!(leave(10001), leave(uid));
    assert_ne!(a.is_ok(), b.is_ok());
    let removed = if a.is_ok() { 10001 } else { uid };
    let blocked = a.err().or(b.err()).unwrap();
    assert!(blocked.as_database_error().unwrap().is_check_violation());
    let status:bool=sqlx::query_scalar(
        "SELECT (SELECT count(*)=1 FROM users WHERE system_admin) AND
            (SELECT count(*)=1 FROM memberships m JOIN roles r ON r.id=m.role_id
                JOIN users u ON u.id=m.user_id WHERE r.builtin AND u.system_admin)
            AND (SELECT count(*)=2 FROM memberships m JOIN roles r ON r.id=m.role_id WHERE NOT r.builtin)")
        .fetch_one(&f.state.pool).await.unwrap();
    assert!(status);
    let notices: Vec<(i64,String)>=sqlx::query_as(
        "SELECT user_id,kind FROM outbox WHERE client_id=$1 AND kind IN ('groups.changed','access.changed') ORDER BY user_id")
        .bind(cid).fetch_all(&f.state.pool).await.unwrap();
    assert_eq!(notices.len(), 2);
    assert!(notices.iter().all(|(_, kind)| kind == "groups.changed"));
    assert_eq!(notices.iter().map(|v| v.0).sum::<i64>(), uid + removed);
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

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn both_builtin_grants_require_renewed_verification_and_clear_recovery_state() {
    let f = Instance::start().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    let mut user = f.browser();
    let uid = user
        .post("auth/register", registration("StaffReady"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let _ = passkey_tests::enrol(&mut user).await;
    let groups = admin.get("admin/groups", 200).await;
    sqlx::query("INSERT INTO appeals(login,user_id,contact,reason,state) VALUES('StaffReady',$1,'test@example.org','fixture','disputed')")
        .bind(uid).execute(&f.state.pool).await.unwrap();
    for group in groups["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["builtin"] == true)
    {
        let mut request = json!({"id":group["id"],"user_id":uid,"password":PASSWORD});
        admin
            .post("admin/groups/member", request.clone(), 400)
            .await;
        request["reason"] = json!("试用授权");
        admin
            .post("admin/groups/member", request.clone(), 401)
            .await;
        request["otp"] = json!(passkey_tests::fresh_otp(&f, 10001, &otp).await);
        let result = admin.post("admin/groups/member", request, 409).await;
        assert!(result["message"].as_str().unwrap().contains("申诉"));
    }
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT dn7_protected($1)")
            .bind(uid)
            .fetch_one(&f.state.pool)
            .await
            .unwrap()
    );
    assert_eq!(user.get("session", 200).await["user"]["id"], uid);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn operator_revocation_keeps_ordinary_session_and_disallows_admin_views() {
    let f = Instance::start().await;
    let (mut admin, otp) = f.enrolled_system_admin().await;
    let mut user = f.browser();
    let uid = user
        .post("auth/register", registration("StaffDaily"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    let _ = passkey_tests::enrol(&mut user).await;
    let operator = admin.get("admin/groups", 200).await["items"][1]["id"].clone();
    sqlx::query("INSERT INTO memberships(role_id,user_id) VALUES($1,$2)")
        .bind(Uuid::parse_str(operator.as_str().unwrap()).unwrap())
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    user.get("admin/overview", 200).await;
    user.get("admin/groups", 403).await;
    admin.post("admin/groups/member",json!({"id":operator,"user_id":uid,"remove":true,
        "reason":"试用结束","password":PASSWORD,"otp":passkey_tests::fresh_otp(&f,10001,&otp).await}),200).await;
    assert_eq!(user.get("session", 200).await["user"]["id"], uid);
    user.get("admin/overview", 403).await;
    f.close().await;
}
