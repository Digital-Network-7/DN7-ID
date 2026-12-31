use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

struct App {
    id: String,
    auth: String,
}

impl App {
    async fn register(system_admin: &mut Browser, name: &str, mode: &str) -> Self {
        let app = system_admin
            .post(
                "admin/apps",
                json!({"service_key":if mode=="internal"{name}else{""},"name":name,"app_type":mode,"policy":"open",
                    "enabled":true,"home":format!("https://{name}.example.org/"),
                    "callbacks":[format!("https://{name}.example.org/return")]}),
                200,
            )
            .await;
        let id = app["id"].as_str().unwrap().to_owned();
        let basic = STANDARD.encode(format!("{id}:{}", app["secret"].as_str().unwrap()));
        Self {
            id,
            auth: format!("Basic {basic}"),
        }
    }

    async fn check(&self, f: &Instance, uid: i64, expected: bool) {
        let path = format!("/api/v1/app/users/{uid}/access");
        let result = protocol(&f.router, &path, &self.auth, &[], 200).await;
        assert_eq!(result, json!({"allowed":expected}));
    }
}

async fn setup() -> (Instance, Browser, App, i64) {
    let f = Instance::start().await;
    let mut system_admin = f.system_admin().await;
    let app = App::register(&mut system_admin, "drive", "internal").await;
    let mut user = f.browser();
    let uid = user
        .post("auth/register", registration("OfflineMember"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    user.post("auth/logout", json!({}), 200).await;
    sqlx::query("INSERT INTO grants(client_id,user_id) VALUES($1,$2)")
        .bind(&app.id)
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    (f, system_admin, app, uid)
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn only_enabled_internal_clients_can_check_their_own_live_grants() {
    let (f, mut system_admin, app, uid) = setup().await;
    let other = App::register(&mut system_admin, "other", "internal").await;
    let external = App::register(&mut system_admin, "forum", "authorized").await;
    let path = format!("/api/v1/app/users/{uid}/access");
    let wrong = STANDARD.encode(format!("{}:{}", app.id, "x".repeat(43)));
    for auth in [
        "",
        "Bearer example",
        &format!("Basic {wrong}"),
        &external.auth,
    ] {
        let result = protocol(&f.router, &path, auth, &[], 401).await;
        assert_eq!(result["error"], "invalid_client");
    }
    app.check(&f, uid, true).await;
    other.check(&f, uid, false).await;
    app.check(&f, 10001, false).await;
    app.check(&f, 999_999_999, false).await;
    sqlx::query("UPDATE grants SET revoked_at=now() WHERE client_id=$1 AND user_id=$2")
        .bind(&app.id)
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    app.check(&f, uid, false).await;
    system_admin
        .post(
            "admin/apps/change",
            json!({"id":app.id,"action":"pause"}),
            200,
        )
        .await;
    let result = protocol(&f.router, &path, &app.auth, &[], 401).await;
    assert_eq!(result["error"], "invalid_client");
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_platform_access_is_independent_of_membership_without_a_session() {
    let (f, mut system_admin, app, uid) = setup().await;
    let developer = roles::create(&mut system_admin, "开发人员").await;
    let tester = roles::create(&mut system_admin, "内测用户").await;
    for group in [&developer, &tester] {
        sqlx::query("INSERT INTO client_roles(client_id,role_id) VALUES ($1,$2)")
            .bind(&app.id)
            .bind(Uuid::parse_str(group["id"].as_str().unwrap()).unwrap())
            .execute(&f.state.pool)
            .await
            .unwrap();
    }
    system_admin
        .post(
            "admin/groups/member",
            json!({"id":developer["id"],"user_id":uid}),
            200,
        )
        .await;
    for policy in ["closed", "any", "all"] {
        let err = sqlx::query("UPDATE clients SET policy=$1 WHERE id=$2")
            .bind(policy)
            .bind(&app.id)
            .execute(&f.state.pool)
            .await
            .unwrap_err();
        assert!(err.as_database_error().unwrap().is_check_violation());
        app.check(&f, uid, true).await;
    }
    system_admin
        .post(
            "admin/groups/member",
            json!({"id":tester["id"],"user_id":uid}),
            200,
        )
        .await;
    app.check(&f, uid, true).await;
    sqlx::query("UPDATE memberships SET expires_at=now()-interval '1 second' WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    app.check(&f, uid, true).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn bans_and_deletion_override_an_open_grant() {
    let (f, _system_admin, app, uid) = setup().await;
    for (change, expected) in [
        ("banned_until=now()+interval '1 day'", false),
        ("banned_until=now()-interval '1 day'", true),
        ("deleting_at=now()", false),
        ("deleting_at=NULL", true),
        ("removed_at=now()", false),
    ] {
        sqlx::query(&format!("UPDATE users SET {change} WHERE id=$1"))
            .bind(uid)
            .execute(&f.state.pool)
            .await
            .unwrap();
        app.check(&f, uid, expected).await;
    }
    f.close().await;
}
