use super::*;
use applications::{basic, registration_form};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use sha2::{Digest, Sha256};

const V: &str = "7leFKB8TVLt5rZMQuUMcW7I7h3pAP5xb3xRftdF3BfU";
pub(super) async fn api(
    f: &Instance,
    client: &Value,
    method: &str,
    data: Value,
    status: u16,
) -> Value {
    let r = Request::post(format!("/api/v1/app/delegations/{method}"))
        .header("authorization", basic(client))
        .header("content-type", "application/json")
        .body(Body::from(data.to_string()))
        .unwrap();
    let r = f.router.clone().oneshot(r).await.unwrap();
    let got = r.status().as_u16();
    let data: Value =
        serde_json::from_slice(&to_bytes(r.into_body(), 32000).await.unwrap()).unwrap_or_default();
    assert_eq!(got, status, "{method} {:?}", data.get("error"));
    data
}
pub(super) async fn grant(f: &Instance, source: &Value, target: &Value, key: &str) -> Value {
    let token = Uuid::new_v4().simple().to_string();
    let id = source["id"].as_str().unwrap();
    sqlx::query("INSERT INTO grants(client_id,user_id) VALUES($1,10001)")
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    sqlx::query("WITH linked AS (
      INSERT INTO app_sessions(sid,client_id) SELECT sid,$1 FROM sessions WHERE user_id=10001 RETURNING sid
    ) INSERT INTO access_tokens(digest,sid,client_id,scopes,expires_at)
        SELECT $2,sid,$1,'{}',now()+interval '15 minutes' FROM linked")
        .bind(id).bind(B64.encode(Sha256::digest(&token))).execute(&f.state.pool).await.unwrap();
    json!({"access_token":token,"target_id":target["id"],"origin":format!("https://{key}.dn7.cn"),
        "source_session_id":Uuid::new_v4(),"session_version":1,"protocol_version":1,"code_challenge":B64.encode(Sha256::digest(V))})
}
pub(super) fn swap(code: &Value, source: &Value, q: &Value) -> Value {
    json!({"code":code["code"],"application_id":source["id"],"origin":q["origin"],"code_verifier":V})
}
pub(super) fn inspect(binding: &Value) -> Value {
    json!({"delegation_id":binding["delegation_id"],"application_id":binding["application_id"],"origin":binding["origin"]})
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_delegation_is_bound_replay_safe_and_stays_revoked() {
    let f = Instance::start().await;
    let mut user = f.system_admin().await;
    let source = user
        .post("admin/apps", registration_form("desk"), 200)
        .await;
    let target = user
        .post("admin/apps", registration_form("drive"), 200)
        .await;
    let other = user
        .post("admin/apps", registration_form("other"), 200)
        .await;
    let q = grant(&f, &source, &target, "desk").await;
    let code = api(&f, &source, "create", q.clone(), 200).await;
    let mut ex = swap(&code, &source, &q);
    api(&f, &other, "exchange", ex.clone(), 403).await;
    ex["code_verifier"] = json!("not-a-match");
    api(&f, &target, "exchange", ex.clone(), 403).await;
    ex["code_verifier"] = json!(V);
    let b = api(&f, &target, "exchange", ex.clone(), 200).await;
    assert_eq!(b["user_id"], 10001);
    assert_eq!(b["active"], true);
    api(&f, &target, "exchange", ex, 400).await;
    let check = inspect(&b);
    assert_eq!(
        api(&f, &other, "introspect", check.clone(), 200).await["active"],
        false
    );
    assert_eq!(
        api(&f, &target, "introspect", check.clone(), 200).await["active"],
        true
    );
    let pending = api(&f, &source, "create", q.clone(), 200).await;
    let links = user.get("account/delegations", 200).await;
    user.post(
        "account/delegations/revoke",
        json!({"id":links["items"][0]["id"]}),
        200,
    )
    .await;
    assert_eq!(
        api(&f, &target, "introspect", check.clone(), 200).await["active"],
        false
    );
    assert_eq!(
        api(&f, &source, "create", q.clone(), 403).await["error"],
        "delegation_revoked"
    );
    let confirm = api(&f, &source, "authorize", q.clone(), 200).await;
    let t = confirm["url"]
        .as_str()
        .unwrap()
        .strip_prefix(&format!("{ORIGIN}/delegate?request="))
        .unwrap();
    let p = format!("account/delegations/confirmation?request={t}");
    let mut other_user = f.browser();
    other_user
        .post("auth/register", registration("AnotherMember"), 200)
        .await;
    other_user.get(&p, 403).await;
    assert_eq!(user.get(&p, 200).await["source"], "DN7-desk");
    user.post(
        "account/delegations/confirmation",
        json!({"request":t,"confirm":true}),
        200,
    )
    .await;
    user.post(
        "account/delegations/confirmation",
        json!({"request":t,"confirm":true}),
        400,
    )
    .await;
    api(&f, &target, "exchange", swap(&pending, &source, &q), 403).await;
    api(&f, &source, "create", q, 200).await;
    assert_eq!(
        api(&f, &target, "introspect", check, 200).await["active"],
        false
    );
    f.close().await;
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_delegation_separate_sources_local_exit_then_global_exit() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let desk = admin
        .post("admin/apps", registration_form("desk"), 200)
        .await;
    let mail = admin
        .post("admin/apps", registration_form("mail"), 200)
        .await;
    let drive = admin
        .post("admin/apps", registration_form("drive"), 200)
        .await;
    let d = grant(&f, &desk, &drive, "desk").await;
    let m = grant(&f, &mail, &drive, "mail").await;
    let mut bad = d.clone();
    bad["origin"] = m["origin"].clone();
    api(&f, &desk, "create", bad, 403).await;
    let mut checks = vec![];
    for (client, q) in [(&desk, &d), (&mail, &m)] {
        let code = api(&f, client, "create", q.clone(), 200).await;
        let b = api(&f, &drive, "exchange", swap(&code, client, q), 200).await;
        checks.push(inspect(&b));
    }
    api(
        &f,
        &desk,
        "revoke-session",
        json!({"source_session_id":d["source_session_id"],"session_version":1}),
        200,
    )
    .await;
    assert_eq!(
        api(&f, &drive, "introspect", checks[0].clone(), 200).await["active"],
        false
    );
    assert_eq!(
        api(&f, &drive, "introspect", checks[1].clone(), 200).await["active"],
        true
    );
    api(&f, &desk, "create", d, 403).await;
    admin.post("auth/logout", json!({}), 200).await;
    assert_eq!(
        api(&f, &drive, "introspect", checks[1].clone(), 200).await["active"],
        false
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM application_events e JOIN application_deliveries d USING(cursor) WHERE kind='delegation.revoked' AND recipient=$1").bind(drive["id"].as_str().unwrap()).fetch_one(&f.state.pool).await.unwrap();
    assert_eq!(count, 2);
    f.close().await;
}

pub(super) async fn runtime(f: &Instance, operator: &mut Browser) {
    let source = operator
        .post("admin/apps", registration_form("source-role"), 200)
        .await;
    let target = operator
        .post("admin/apps", registration_form("target-role"), 200)
        .await;
    f.state
        .managed_service_headers(
            target["id"].as_str().unwrap(),
            1,
            &axum::http::Method::GET,
            "https://target-role.dn7.cn/info",
        )
        .await
        .unwrap();
    let q = grant(f, &source, &target, "source-role").await;
    let code = api(f, &source, "create", q.clone(), 200).await;
    let b = api(f, &target, "exchange", swap(&code, &source, &q), 200).await;
    assert_eq!(
        api(f, &target, "introspect", inspect(&b), 200).await["active"],
        true
    );
    api(f, &target, "revoke", inspect(&b), 200).await;
    assert_eq!(
        api(f, &target, "introspect", inspect(&b), 200).await["active"],
        false
    );
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_delegation_cleanup_includes_indirect_target_once() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let src = admin
        .post("admin/apps", registration_form("src"), 200)
        .await;
    let target = admin
        .post("admin/apps", registration_form("target"), 200)
        .await;
    let mut u = f.browser();
    let id = u
        .post("auth/register", registration("IndirectUser"), 200)
        .await["user"]["id"]
        .as_i64()
        .unwrap();
    sqlx::query(
        "INSERT INTO delegation_links(user_id,source_id,target_id,debug,established_at,blocked)
        VALUES($1,$2,$3,false,now(),true),($1,$2,$3,true,now(),false)",
    )
    .bind(id)
    .bind(src["id"].as_str().unwrap())
    .bind(target["id"].as_str().unwrap())
    .execute(&f.state.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET deleting_at=now()-interval '16 days' WHERE id=$1")
        .bind(id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    dn7_id::jobs::clean(&f.state).await.unwrap();
    let receivers: Vec<String> = sqlx::query_scalar(
        "SELECT client_id FROM outbox WHERE kind='account.removed' AND user_id=$1",
    )
    .bind(id)
    .fetch_all(&f.state.pool)
    .await
    .unwrap();
    assert_eq!(receivers, vec![target["id"].as_str().unwrap()]);
    f.close().await;
}
