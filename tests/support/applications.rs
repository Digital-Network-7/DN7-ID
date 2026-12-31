use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

pub(super) fn registration_form(key: &str) -> Value {
    json!({"app_type":"internal","service_key":key,"name":format!("DN7-{key}"),"home":format!("https://{key}.dn7.cn/"),
        "callbacks":[format!("https://{key}.dn7.cn/cb")],"enabled":true,"login_enabled":true,
        "can_call":true,"can_provide":true,"capabilities":["storage"],"protocol_version":2,"min_protocol_version":1})
}
pub(super) fn basic(client: &Value) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!(
            "{}:{}",
            client["id"].as_str().unwrap(),
            client["secret"].as_str().unwrap()
        ))
    )
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_registry_preserves_keys_and_separates_login() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut form = registration_form("drive");
    let first = admin.post("admin/apps", form.clone(), 200).await;
    let auth = basic(&first);
    for key in ["", "d", "id", "Drive", "bad.key", "-test"] {
        let mut bad = registration_form("invalid");
        bad["service_key"] = json!(key);
        admin.post("admin/apps", bad, 400).await;
    }
    let list = admin.get("admin/apps", 200).await;
    let apps = list["items"].as_array().unwrap();
    assert_eq!(
        apps.iter()
            .filter(|a| a["builtin"] == true && a["service_key"] == "id")
            .count(),
        1
    );
    assert!(apps.iter().all(|a| a.get("product").is_none()));
    for action in ["pause", "delete", "rotate", "revoke"] {
        admin
            .post(
                "admin/apps/change",
                json!({"id":"dn7_identity","action":action,"confirm":true,"name":"DN7-ID"}),
                403,
            )
            .await;
    }
    let mut duplicate = registration_form("other");
    duplicate["name"] = json!("dn7-DRIVE");
    admin.post("admin/apps", duplicate, 409).await;
    form["id"] = first["id"].clone();
    form["service_key"] = json!("changed");
    admin.post("admin/apps/preview", form.clone(), 409).await;
    form["service_key"] = json!("drive");
    form["login_enabled"] = json!(false);
    form["callbacks"] = json!([]);
    let review = admin.post("admin/apps/preview", form.clone(), 200).await;
    form["preview"] = review["preview"].clone();
    admin.post("admin/apps", form.clone(), 200).await;
    protocol(&f.router, "/api/v1/app/groups", &auth, &[], 200).await;
    assert!(
        !f.state
            .client(first["id"].as_str().unwrap())
            .await
            .unwrap()
            .enabled
    );
    admin
        .post(
            "admin/apps/change",
            json!({"id":first["id"],"action":"delete","confirm":true,"name":"DN7-drive"}),
            200,
        )
        .await;
    admin
        .post("admin/apps", registration_form("drive"), 409)
        .await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_registry_migration_matches_ids_only() {
    let f = Instance::start().await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::raw_sql("CREATE SCHEMA oldapps; SET LOCAL search_path TO oldapps")
        .execute(&mut *tx)
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for m in migrations.iter().filter(|m| m.version < 29) {
        sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
    }
    sqlx::raw_sql(r#"INSERT INTO clients(id,product,name,secret_hash,home,callbacks,app_type,policy,enabled)
     SELECT a,'DN7','Old '||a,'hash-'||a,'https://drive.dn7.cn',ARRAY['https://drive.dn7.cn/login'],'internal','open',true
     FROM unnest(ARRAY['first','second','third']) a;
     SELECT set_config('dn7.application_keys','{"first":"drive","second":"dist"}',true);"#)
   .execute(&mut *tx).await.unwrap();
    let ddl = &migrations.iter().find(|m| m.version == 29).unwrap().sql;
    sqlx::raw_sql(ddl).execute(&mut *tx).await.unwrap();
    let valid:bool=sqlx::query_scalar("SELECT count(*)=3 AND bool_and(secret_hash='hash-'||id AND enabled AND
 CASE id WHEN 'first' THEN service_key='drive' AND name='DN7-Drive' WHEN 'second' THEN service_key='dist' AND name='DN7-Distribution'
 ELSE service_key LIKE 'app-%' END) FROM clients WHERE NOT builtin").fetch_one(&mut *tx).await.unwrap();
    assert!(valid);
    tx.rollback().await.unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_directory_selectors_and_debug_isolation() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let mut desk = registration_form("desk");
    desk["manual_origins"] = json!(["https://other.dn7.cn"]);
    let source = a.post("admin/apps", desk, 200).await;
    let auth = basic(&source);
    let mut drive = registration_form("drive");
    drive["debug_api_url"] = json!("https://dev-drive.dn7.cn/api");
    let target = a.post("admin/apps", drive, 200).await;
    let id = target["id"].as_str().unwrap();
    let list = protocol(&f.router, "/api/v1/app/applications", &auth, &[], 200).await;
    let rows = list["items"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let single = protocol(
        &f.router,
        "/api/v1/app/applications/by-key/drive",
        &auth,
        &[],
        200,
    )
    .await;
    let by_id = protocol(
        &f.router,
        &format!("/api/v1/app/applications/{id}"),
        &auth,
        &[],
        200,
    )
    .await;
    assert_eq!(by_id, single);
    assert_eq!(single["api_url"], "https://drive.dn7.cn");
    assert_eq!(single["application_id"], id);
    assert_eq!(single["protocol_version"], 2);
    assert_eq!(single["capabilities"], json!(["storage"]));
    assert!(single["resource"].as_str().unwrap().ends_with(id));
    for key in [
        "secret",
        "callback",
        "manual_origins",
        "user_id",
        "webhook",
        "dev-drive.dn7.cn",
    ] {
        assert!(!list.to_string().contains(key));
    }
    let ext=a.post("admin/apps",json!({"name":"External","home":"https://site.org","callbacks":["https://site.org/return"],"enabled":true,"policy":"open"}),200).await;
    protocol(
        &f.router,
        "/api/v1/app/applications",
        &basic(&ext),
        &[],
        401,
    )
    .await;
    let debug = a
        .post(
            "admin/apps/debug",
            json!({"id":source["id"],"action":"enable","callbacks":["https://localhost:8443/cb"]}),
            200,
        )
        .await;
    let dev = basic(&debug);
    protocol(&f.router, "/api/v1/app/applications", &dev, &[], 403).await;
    protocol(
        &f.router,
        "/api/v1/app/applications/by-key/drive",
        &dev,
        &[],
        404,
    )
    .await;
    a.post(
        "admin/apps/debug",
        json!({"id":id,"action":"enable","callbacks":["https://localhost:8444/cb"]}),
        200,
    )
    .await;
    let d = protocol(
        &f.router,
        "/api/v1/app/applications/by-key/drive",
        &dev,
        &[],
        200,
    )
    .await;
    assert_eq!(d["api_url"], "https://dev-drive.dn7.cn/api");
    assert_ne!(d["resource"], single["resource"]);
    a.post("admin/apps/change", json!({"action":"pause","id":id}), 200)
        .await;
    let paused = protocol(
        &f.router,
        "/api/v1/app/applications/by-key/drive",
        &auth,
        &[],
        200,
    )
    .await;
    assert_eq!(paused["status"], "disabled");
    assert!(paused["security_version"].as_i64() > single["security_version"].as_i64());
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_events_replay_ack_and_snapshot() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let source = a.post("admin/apps", registration_form("desk"), 200).await;
    let auth = basic(&source);
    let state = protocol(&f.router, "/api/v1/app/state", &auth, &[], 200).await;
    let cursor = state["cursor"].as_i64().unwrap();
    assert!(state.get("items").is_none());
    let item = a.post("admin/apps", registration_form("drive"), 200).await;
    let id = &item["id"];
    a.post("admin/apps/change", json!({"id":id,"action":"rotate"}), 200)
        .await;
    a.post(
        "admin/apps/change",
        json!({"id":id,"action":"delete","name":"DN7-drive","confirm":true}),
        200,
    )
    .await;
    let events = protocol(
        &f.router,
        &format!("/api/v1/app/events?cursor={cursor}"),
        &auth,
        &[],
        200,
    )
    .await;
    let items = events["items"].as_array().unwrap();
    assert_eq!(
        items
            .iter()
            .map(|e| e["type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "application.created",
            "application.secret_rotated",
            "application.deleted"
        ]
    );
    assert!(
        items
            .iter()
            .all(|e| e.get("user_id").is_none() && e["application_id"] == *id)
    );
    let eid = items[2]["id"].as_str().unwrap();
    for _ in 0..2 {
        protocol(
            &f.router,
            "/api/v1/app/events/ack",
            &auth,
            &[("event_id", eid)],
            200,
        )
        .await;
    }
    let snap = protocol(&f.router, "/api/v1/app/state/snapshot", &auth, &[], 200).await;
    assert_eq!(snap["cursor"], events["cursor"]);
    assert!(
        snap["deleted"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["application_id"] == *id)
    );
    assert!(snap["revoked_instances"].is_array());
    sqlx::query("UPDATE application_events SET created_at=now()-interval '91 days'")
        .execute(&f.state.pool)
        .await
        .unwrap();
    dn7_id::jobs::clean(&f.state).await.unwrap();
    let gap = protocol(
        &f.router,
        &format!("/api/v1/app/events?cursor={cursor}"),
        &auth,
        &[],
        409,
    )
    .await;
    assert_eq!(gap["error"], "snapshot_required");
    f.close().await;
}
