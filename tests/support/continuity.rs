//! Lifecycle regressions against real local database and cache services.
use super::*;
use applications::{basic, registration_form};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use delegations::{api, grant, inspect, swap};
use sha2::{Digest, Sha256};

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_managed_slot_survives_restart_and_revocation() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let target = admin
        .post("admin/apps", registration_form("drive"), 200)
        .await;
    let id = target["id"].as_str().unwrap();
    let tmp = case_dir();
    let identity = tmp.join("identity.json");
    Config::initialize(&identity).unwrap();
    let start = || {
        let mut c = Config::local_files(
            &identity,
            f.state.cfg.database.clone(),
            f.state.cfg.redis.clone(),
            ORIGIN.into(),
        )
        .unwrap();
        c.namespace = f.state.cfg.namespace.clone();
        State::connect(c)
    };
    let method = &axum::http::Method::GET;
    let uri = "https://drive.dn7.cn/files";
    for _ in 0..2 {
        let node = start().await.unwrap();
        node.managed_service_headers(id, 1, method, uri)
            .await
            .unwrap();
        node.pool.close().await;
    }
    let rows = admin.get("admin/apps/dn7_identity/instances", 200).await;
    let instances = rows["items"].as_array().unwrap();
    admin
        .post(
            "admin/apps/instances/revoke",
            json!({"id":"dn7_identity","instance_id":instances[0]["instance_id"]}),
            200,
        )
        .await;
    let node = start().await.unwrap();
    let denied = node
        .managed_service_headers(id, 1, method, uri)
        .await
        .is_err();
    admin
        .post(
            "admin/apps/change",
            json!({"id":"dn7_identity","action":"emergency","confirm":true}),
            200,
        )
        .await;
    node.managed_service_headers(id, 1, method, uri)
        .await
        .unwrap();
    node.pool.close().await;
    f.close().await;
    std::fs::remove_dir_all(tmp).unwrap();
    assert!(
        denied,
        "restarting must not automatically re-enroll a revoked slot"
    );
    assert_eq!(instances.len(), 1);
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_debug_mapping_uses_the_effective_origin() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    for (key, base, debug) in [
        ("alpha", "", "https://alpha.dn7.cn"),
        (
            "bravo",
            "https://bravo.dn7.cn/api",
            "https://BRAVO.dn7.cn:443/api/",
        ),
    ] {
        let mut data = registration_form(key);
        data["api_url"] = json!(base);
        data["debug_api_url"] = json!(debug);
        a.post("admin/apps", data, 400).await;
    }
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_deleted_source_does_not_erase_cleanup_obligations() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let src = a.post("admin/apps", registration_form("desk"), 200).await;
    let target = a.post("admin/apps", registration_form("drive"), 200).await;
    let mut user = f.browser();
    let user_id = user
        .post("auth/register", registration("LongTermUser"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    sqlx::query(
        "INSERT INTO delegation_links(user_id,source_id,target_id,debug,established_at)
 VALUES($1,$2,$3,false,now())",
    )
    .bind(user_id)
    .bind(src["id"].as_str().unwrap())
    .bind(target["id"].as_str().unwrap())
    .execute(&f.state.pool)
    .await
    .unwrap();
    a.post(
        "admin/apps/change",
        json!({"id":src["id"],"action":"delete","name":"DN7-desk","confirm":true}),
        200,
    )
    .await;
    sqlx::query("UPDATE users SET deleting_at=now()-interval '16 days' WHERE id=$1")
        .bind(user_id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    dn7_id::jobs::clean(&f.state).await.unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE kind='account.removed' AND user_id=$1 AND client_id=$2",
    )
    .bind(user_id)
    .bind(target["id"].as_str().unwrap())
    .fetch_one(&f.state.pool)
    .await
    .unwrap();
    f.close().await;
    assert_eq!(n, 1);
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_service_only_cleanup_ack() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let mut form = registration_form("vault");
    form["login_enabled"] = json!(false);
    form["callbacks"] = json!([]);
    let target = a.post("admin/apps", form, 200).await;
    let auth = basic(&target);
    let uid = target["id"].as_str().unwrap();
    let id:Uuid=sqlx::query_scalar("INSERT INTO outbox(client_id,user_id,kind,payload,state) VALUES($1,10001,'account.removed','{}','waiting') RETURNING id")
   .bind(uid).fetch_one(&f.state.pool).await.unwrap();
    let result = protocol(&f.router, "/oauth/events", &auth, &[], 200).await;
    assert_eq!(result["items"][0]["id"], id.to_string());
    protocol(
        &f.router,
        "/oauth/events",
        &auth,
        &[("event_id", &id.to_string()), ("result", "no_data")],
        200,
    )
    .await;
    assert_eq!(
        protocol(&f.router, "/oauth/events", &auth, &[], 200).await["items"],
        json!([])
    );
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_no_delegated_login_after_activity_marker_expiry() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let src = a.post("admin/apps", registration_form("desk"), 200).await;
    let target = a.post("admin/apps", registration_form("drive"), 200).await;
    let q = grant(&f, &src, &target, "desk").await;
    let code = api(&f, &src, "create", q.clone(), 200).await;
    let b = api(&f, &target, "exchange", swap(&code, &src, &q), 200).await;
    let sid: String = sqlx::query_scalar("SELECT sid FROM sessions WHERE user_id=10001")
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    let key = format!(
        "{}:active:{}",
        f.state.cfg.namespace,
        B64.encode(Sha256::digest(sid))
    );
    let mut cache = redis::Client::open(f.state.cfg.redis.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    assert_eq!(
        redis::cmd("DEL")
            .arg(key)
            .query_async::<i32>(&mut cache)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        api(&f, &target, "introspect", inspect(&b), 200).await["active"],
        false
    );
    api(&f, &src, "create", q, 403).await;
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_paused_recipient_catches_up_on_removal() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let app = a.post("admin/apps", registration_form("vault"), 200).await;
    let removed = a
        .post("admin/apps", registration_form("retiring"), 200)
        .await;
    let auth = basic(&app);
    let cursor = protocol(&f.router, "/api/v1/app/state", &auth, &[], 200).await["cursor"]
        .as_i64()
        .unwrap();
    a.post(
        "admin/apps/change",
        json!({"id":app["id"],"action":"pause","confirm":true}),
        200,
    )
    .await;
    a.post(
        "admin/apps/change",
        json!({"id":removed["id"],"action":"delete","name":"DN7-retiring","confirm":true}),
        200,
    )
    .await;
    a.post(
        "admin/apps/change",
        json!({"id":app["id"],"action":"resume","confirm":true}),
        200,
    )
    .await;
    let result = protocol(
        &f.router,
        &format!("/api/v1/app/events?cursor={cursor}"),
        &auth,
        &[],
        200,
    )
    .await;
    f.close().await;
    assert!(
        result["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["application_id"] == removed["id"] && ev["type"] == "application.deleted")
    );
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_debug_changes_leave_production_delegations_active() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let src = a.post("admin/apps", registration_form("desk"), 200).await;
    let target = a.post("admin/apps", registration_form("drive"), 200).await;
    let q = grant(&f, &src, &target, "desk").await;
    let code = api(&f, &src, "create", q.clone(), 200).await;
    let b = api(&f, &target, "exchange", swap(&code, &src, &q), 200).await;
    let id = target["id"].as_str().unwrap();
    let dev = a
        .post(
            "admin/apps/debug",
            json!({"id":id,"action":"enable","callbacks":["https://localhost:8444/cb"]}),
            200,
        )
        .await;
    let versions = || {
        sqlx::query_as::<_,(i64,i64)>("SELECT p.security_version,d.security_version FROM clients p JOIN clients d ON d.debug_parent=p.id WHERE d.id=$1")
     .bind(dev["id"].as_str().unwrap()).fetch_one(&f.state.pool)
    };
    let old = versions().await.unwrap();
    let mut cfg = registration_form("drive");
    cfg["id"] = json!(id);
    cfg["debug_api_url"] = json!("https://drive-test.dn7.cn/");
    cfg["debug_verify_url"] = json!("https://drive-test.dn7.cn/api/dn7/session/verify");
    cfg["preview"] = a.post("admin/apps/preview", cfg.clone(), 200).await["preview"].clone();
    a.post("admin/apps", cfg, 200).await;
    let updated = versions().await.unwrap();
    let still_live = api(&f, &target, "introspect", inspect(&b), 200).await;
    f.close().await;
    assert_eq!(old.0, updated.0);
    assert!(updated.1 > old.1);
    assert_eq!(still_live["active"], true);
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_continuity_expired_debug_target_does_not_reuse_old_epoch() {
    let f = Instance::start().await;
    let mut a = f.system_admin().await;
    let target = a.post("admin/apps", registration_form("drive"), 200).await;
    let id = target["id"].as_str().unwrap();
    let dev = a
        .post(
            "admin/apps/debug",
            json!({"id":id,"action":"enable","callbacks":["https://localhost:8444/cb"]}),
            200,
        )
        .await;
    let child = dev["id"].as_str().unwrap();
    let old:i64=sqlx::query_scalar("UPDATE clients SET debug_until=now()-interval '1 minute' WHERE id=$1 RETURNING security_version").bind(child).fetch_one(&f.state.pool).await.unwrap();
    a.post("admin/apps/debug", json!({"id":id,"action":"renew"}), 200)
        .await;
    let new: i64 = sqlx::query_scalar("SELECT security_version FROM clients WHERE id=$1")
        .bind(child)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    f.close().await;
    assert!(
        new > old,
        "a renewed debug target must reject earlier grants"
    );
}
