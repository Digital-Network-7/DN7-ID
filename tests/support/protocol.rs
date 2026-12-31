use super::*;
use applications::{basic, registration_form};

async fn asset(f: &Instance, file: &str) -> Value {
    let res = f
        .router
        .clone()
        .oneshot(
            Request::get(format!("/protocol/v1/{file}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "{file}");
    assert!(
        res.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    serde_json::from_slice(&to_bytes(res.into_body(), 2_000_000).await.unwrap()).unwrap()
}
fn check(doc: &Value, schema: &Value, v: &Value) {
    if let Some(reference) = schema["$ref"].as_str() {
        return check(
            doc,
            doc.pointer(reference.strip_prefix('#').unwrap()).unwrap(),
            v,
        );
    }
    if let Some(variants) = schema["oneOf"].as_array() {
        let variant = variants
            .iter()
            .find(|item| item["properties"]["active"]["const"] == v["active"])
            .expect("known active flag");
        return check(doc, variant, v);
    }
    if let Some(allowed) = schema["enum"].as_array() {
        assert!(allowed.contains(v), "outside schema enum")
    }
    if schema.get("const").is_some() {
        assert_eq!(&schema["const"], v)
    }
    if schema["type"].is_array() && v.is_null() {
        assert!(schema["type"].as_array().unwrap().contains(&json!("null")));
        return;
    }
    match schema["type"]
        .as_str()
        .or_else(|| schema["type"][0].as_str())
    {
        Some("object") => {
            let object = v.as_object().expect("object");
            for key in schema["required"].as_array().into_iter().flatten() {
                assert!(object.contains_key(key.as_str().unwrap()), "missing {key}")
            }
            for (key, val) in object {
                if let Some(prop) = schema["properties"].get(key) {
                    check(doc, prop, val)
                } else {
                    assert_ne!(schema["additionalProperties"], false, "undocumented {key}")
                }
            }
        }
        Some("array") => {
            for item in v.as_array().unwrap() {
                check(doc, &schema["items"], item)
            }
        }
        Some("string") => assert!(v.is_string(), "expected string"),
        Some("integer") => assert!(v.is_i64(), "expected integer"),
        Some("boolean") => assert!(v.is_boolean(), "expected boolean"),
        other => panic!("undefined schema type {other:?}"),
    }
}
#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn app14_contract_examples_and_runtime_follow_published_schema() {
    let f = Instance::start().await;
    let doc = asset(&f, "openapi.json").await;
    let samples = asset(&f, "examples.json").await;
    let validate =
        |schema: &str, data: &Value| check(&doc, &doc["components"]["schemas"][schema], data);
    for sample in samples.as_array().unwrap() {
        validate(sample["schema"].as_str().unwrap(), &sample["body"])
    }
    let mut a = f.system_admin().await;
    let src = a.post("admin/apps", registration_form("desk"), 200).await;
    let dest = a.post("admin/apps", registration_form("drive"), 200).await;
    let auth = basic(&src);
    for (path, model) in [
        ("applications", "Directory"),
        ("applications/by-key/drive", "Service"),
        ("state", "Stamp"),
        ("state/snapshot", "Snapshot"),
        ("events", "Events"),
    ] {
        validate(
            model,
            &protocol(&f.router, &format!("/api/v1/app/{path}"), &auth, &[], 200).await,
        );
    }
    let resource = format!("urn:dn7:app:prod:{}", dest["id"].as_str().unwrap());
    let issued = app_tokens::issue(
        &f,
        &auth,
        &resource,
        &app_tokens::Proof::new().sign(),
        1,
        200,
    )
    .await;
    validate("TokenResponse", &issued);
    let active = app_tokens::inspect(&f, &basic(&dest), &issued).await;
    assert_eq!(active["active"], true);
    validate("TokenStatus", &active);
    let inactive = app_tokens::inspect(&f, &auth, &issued).await;
    assert_eq!(inactive["active"], false);
    validate("TokenStatus", &inactive);
    let q = delegations::grant(&f, &src, &dest, "desk").await;
    validate("Start", &q);
    let code = delegations::api(&f, &src, "create", q.clone(), 200).await;
    validate("Grant", &code);
    let b = delegations::api(
        &f,
        &dest,
        "exchange",
        delegations::swap(&code, &src, &q),
        200,
    )
    .await;
    validate("Delegated", &b);
    let body = delegations::inspect(&b);
    validate(
        "DelegationStatus",
        &delegations::api(&f, &dest, "introspect", body.clone(), 200).await,
    );
    validate("Links", &a.get("account/delegations", 200).await);
    validate(
        "Instances",
        &a.get(
            &format!("admin/apps/{}/instances", src["id"].as_str().unwrap()),
            200,
        )
        .await,
    );
    let _ = delegations::api(&f, &dest, "revoke", body.clone(), 200).await;
    validate(
        "DelegationStatus",
        &delegations::api(&f, &dest, "introspect", body, 200).await,
    );
    validate(
        "Events",
        &protocol(&f.router, "/api/v1/app/events", &basic(&dest), &[], 200).await,
    );
    f.close().await;
}
