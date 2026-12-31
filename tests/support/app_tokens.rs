use super::*;
use applications::{basic, registration_form};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, PointConversionForm},
    nid::Nid,
    pkey::PKey,
};

pub(super) struct Proof(Header, EncodingKey);
impl Proof {
    pub(super) fn new() -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let pair = EcKey::generate(&group).unwrap();
        let xy = pair
            .public_key()
            .to_bytes(
                &group,
                PointConversionForm::UNCOMPRESSED,
                &mut BigNumContext::new().unwrap(),
            )
            .unwrap();
        let key = PKey::from_ec_key(pair)
            .unwrap()
            .private_key_to_pem_pkcs8()
            .unwrap();
        let mut h = Header::new(Algorithm::ES256);
        h.typ = Some("dpop+jwt".into());
        h.jwk=Some(serde_json::from_value(json!({"kty":"EC","crv":"P-256","x":B64.encode(&xy[1..33]),"y":B64.encode(&xy[33..])})).unwrap());
        Self(h, EncodingKey::from_ec_pem(&key).unwrap())
    }
    pub(super) fn sign(&self) -> String {
        jsonwebtoken::encode(&self.0,&json!({"iat":chrono::Utc::now().timestamp(),"jti":Uuid::new_v4(),"htm":"POST","htu":format!("{ORIGIN}/api/v1/app/token")}),&self.1).unwrap()
    }
}
pub(super) async fn issue(
    f: &Instance,
    auth: &str,
    resource: &str,
    proof: &str,
    version: i32,
    status: u16,
) -> Value {
    let body = serde_urlencoded::to_string([
        ("grant_type", "client_credentials"),
        ("resource", resource),
        ("protocol_version", &version.to_string()),
    ])
    .unwrap();
    let request = Request::post("/api/v1/app/token")
        .header("Authorization", auth)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(body))
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let actual = response.status().as_u16();
    let value: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 32000).await.unwrap()).unwrap();
    assert_eq!(actual, status, "token status {:?}", value.get("error"));
    value
}
pub(super) async fn inspect(f: &Instance, auth: &str, t: &Value) -> Value {
    protocol(
        &f.router,
        "/api/v1/app/token/introspect",
        auth,
        &[("token", t["access_token"].as_str().unwrap())],
        200,
    )
    .await
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_token_binds_sender_and_audience_across_rotation() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let app = admin
        .post("admin/apps", registration_form("desk"), 200)
        .await;
    let drive = admin
        .post("admin/apps", registration_form("drive"), 200)
        .await;
    let target = basic(&drive);
    let auth = basic(&app);
    let resource = format!("urn:dn7:app:prod:{}", drive["id"].as_str().unwrap());
    let key = Proof::new();
    let proof = key.sign();
    let t = issue(&f, &auth, &resource, &proof, 1, 200).await;
    assert_eq!(t["token_type"], "DPoP");
    assert_eq!(t["expires_in"], 86400);
    assert!(t.get("refresh_token").is_none());
    assert_eq!(
        json!(
            jsonwebtoken::decode_header(t["access_token"].as_str().unwrap())
                .unwrap()
                .typ
        ),
        "at+jwt"
    );
    let info = inspect(&f, &target, &t).await;
    assert_eq!(info["active"], true);
    assert_eq!(info["sub"], app["id"]);
    assert_eq!(info["aud"], resource);
    assert!(info["cnf"]["jkt"].is_string());
    assert!(info.get("user_id").is_none());
    assert_eq!(inspect(&f, &auth, &t).await, json!({"active":false}));
    assert_eq!(
        issue(&f, &auth, &resource, &proof, 1, 400).await["error"],
        "invalid_dpop_proof"
    );
    assert_eq!(
        issue(&f, &auth, &resource, &key.sign(), 3, 409).await["error"],
        "protocol_incompatible"
    );
    let fresh = issue(&f, &auth, &resource, &key.sign(), 1, 200).await;
    assert_eq!(t["instance_id"], fresh["instance_id"]);
    let other = issue(&f, &auth, &resource, &Proof::new().sign(), 2, 200).await;
    assert_ne!(other["instance_id"], fresh["instance_id"]);
    admin
        .post(
            "admin/apps/change",
            json!({"action":"rotate","id":app["id"]}),
            200,
        )
        .await;
    assert_eq!(inspect(&f, &target, &t).await["active"], true);
    admin
        .post(
            "admin/apps/instances/revoke",
            json!({"id":app["id"],"instance_id":fresh["instance_id"]}),
            200,
        )
        .await;
    assert_eq!(inspect(&f, &target, &t).await["active"], false);
    issue(&f, &auth, &resource, &key.sign(), 1, 403).await;
    assert_eq!(inspect(&f, &target, &other).await["active"], true);
    let snapshot = protocol(&f.router, "/api/v1/app/state/snapshot", &target, &[], 200).await;
    assert_eq!(
        snapshot["revoked_instances"][0]["instance_id"],
        t["instance_id"]
    );
    admin
        .post(
            "admin/apps/change",
            json!({"action":"emergency","id":app["id"],"confirm":true}),
            200,
        )
        .await;
    assert_eq!(inspect(&f, &target, &other).await["active"], false);
    issue(&f, &auth, &resource, &key.sign(), 1, 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_token_managed_identity_and_debug_boundaries() {
    let f = Instance::start().await;
    let mut admin = f.system_admin().await;
    let mut form = registration_form("drive");
    form["debug_api_url"] = json!("https://dev-drive.dn7.cn");
    let target = admin.post("admin/apps", form, 200).await;
    let source = admin
        .post("admin/apps", registration_form("desk"), 200)
        .await;
    let id = target["id"].as_str().unwrap();
    let debug=admin.post("admin/apps/debug",json!({"id":source["id"],"action":"enable","callbacks":["https://localhost:8443/return"]}),200).await;
    let other = admin
        .post(
            "admin/apps/debug",
            json!({"id":id,"action":"enable","callbacks":["https://localhost:8444/return"]}),
            200,
        )
        .await;
    let dev = basic(&debug);
    let prod = basic(&target);
    let key = Proof::new();
    issue(
        &f,
        &dev,
        &format!("urn:dn7:app:prod:{id}"),
        &key.sign(),
        1,
        403,
    )
    .await;
    let data = issue(
        &f,
        &dev,
        &format!("urn:dn7:app:debug:{id}"),
        &key.sign(),
        1,
        200,
    )
    .await;
    assert_eq!(inspect(&f, &prod, &data).await["active"], false);
    assert_eq!(inspect(&f, &basic(&other), &data).await["active"], true);
    admin
        .post(
            "admin/apps/change",
            json!({"id":source["id"],"action":"emergency","confirm":true}),
            200,
        )
        .await;
    assert_eq!(inspect(&f, &basic(&other), &data).await["active"], false);
    let method = axum::http::Method::GET;
    let uri = "https://drive.dn7.cn/files";
    let headers = f
        .state
        .managed_service_headers(id, 1, &method, uri)
        .await
        .unwrap();
    let token = json!({"access_token":headers["authorization"].to_str().unwrap().strip_prefix("DPoP ").unwrap()});
    assert!(headers["dpop"].is_sensitive());
    assert_eq!(
        inspect(&f, &prod, &token).await["application_id"],
        "dn7_identity"
    );
    assert!(
        f.state
            .managed_service_headers(id, 1, &method, "https://desk.dn7.cn/files")
            .await
            .is_err()
    );
    let rotated = admin
        .post(
            "admin/apps/change",
            json!({"id":"dn7_identity","action":"emergency","confirm":true}),
            200,
        )
        .await;
    assert!(rotated.get("secret").is_none());
    assert_eq!(inspect(&f, &prod, &token).await["active"], false);
    let replacement = admin
        .post(
            "admin/apps/debug",
            json!({"action":"reveal","id":source["id"]}),
            200,
        )
        .await;
    assert!(replacement["secret"].is_string() && replacement["secret"] != debug["secret"]);
    f.close().await;
}
