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
