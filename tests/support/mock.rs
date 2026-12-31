use super::*;

async fn request(f: &Instance, query: &str, expected: u16) -> Value {
    let res = f
        .router
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/mock{query}"))
                .header("origin", "https://docs.example.org")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), expected, "{query}");
    assert_eq!(res.headers()["x-dn7-mock"], "true");
    assert_eq!(res.headers()["cache-control"], "no-store");
    assert_eq!(res.headers()["access-control-allow-origin"], "*");
    for name in [
        "access-control-allow-credentials",
        "set-cookie",
        "location",
        "www-authenticate",
    ] {
        assert!(!res.headers().contains_key(name));
    }
    let body = to_bytes(res.into_body(), 4096).await.unwrap();
    if body.is_empty() {
        assert!(query.contains("endpoint=revoke"));
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    }
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn anonymous_samples_keep_data_public_and_separate() {
    let f = Instance::start().await;
    let sample = request(&f, "", 200).await;
    assert!(sample["nickname"].is_string());
    assert!(Uuid::parse_str(sample["sub"].as_str().unwrap()).is_ok());
    assert_eq!(
        request(&f, "?scope=openid", 200).await,
        json!({"sub":sample["sub"]})
    );
    let site = request(
        &f,
        "?app_type=authorized&endpoint=userinfo&scope=openid+profile+email+registered",
        200,
    )
    .await;
    assert_eq!(site["sub"], sample["sub"]);
    assert!(site["email"].as_str().unwrap().ends_with(".invalid"));
    assert!(site["registered_at"].is_string());
    for k in ["id", "preferred_username", "groups", "sid", "mfa_enabled"] {
        assert!(site.get(k).is_none(), "{k}")
    }
    let internal = request(&f, "?app_type=internal&scope=openid", 200).await;
    assert_eq!(internal["sub"], "10002");
    assert_eq!(internal["id"], 10002);
    assert!(internal["groups"].is_array());
    assert_eq!(internal["is_system_admin"], false);
    for flag in ["super_admin", "admin"] {
        assert!(internal.get(flag).is_none());
        assert!(site.get(flag).is_none());
    }
    assert!(internal.get("email").is_none());
    let mut system_admin = f.system_admin().await;
    let count = "SELECT (SELECT count(*) FROM audit)+(SELECT count(*) FROM sessions)+(SELECT count(*) FROM grants)+(SELECT count(*) FROM access_tokens)+(SELECT count(*) FROM clients)";
    let before: i64 = sqlx::query_scalar(count)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(system_admin.get("mock", 200).await, sample);
    assert_eq!(
        system_admin.get("mock?app_type=internal", 200).await,
        internal
    );
    for mode in ["internal", "authorized"] {
        let get = |name: &str| format!("?app_type={mode}&endpoint={name}");
        let result = request(&f, &get("token"), 200).await;
        assert!(
            result["access_token"]
                .as_str()
                .unwrap()
                .starts_with("mock_")
        );
        assert!(!result["id_token"].as_str().unwrap().contains('.'));
        assert_eq!(result.get("refresh_token").is_some(), mode == "internal");
        let payload = request(&f, &get("id_token"), 200).await;
        let inspected = request(&f, &get("introspect"), 200).await;
        assert_eq!(payload["aud"], inspected["client_id"]);
        assert_eq!(inspected["active"], true);
        assert_eq!(
            inspected.get("groups"),
            (mode == "internal").then_some(&internal["groups"])
        );
        assert!(payload.get("groups").is_none());
        for flag in ["admin", "super_admin", "is_system_admin"] {
            assert!(payload.get(flag).is_none());
            assert_eq!(
                inspected.get(flag),
                internal.get(flag).filter(|_| mode == "internal")
            );
        }
        assert_eq!(inspected["iss"], payload["iss"]);
        assert!(
            payload["iss"]
                .as_str()
                .unwrap()
                .starts_with("https://id.example.invalid")
        );
        assert_eq!(payload["sub"], inspected["sub"]);
        assert_eq!(payload.get("sid").is_some(), mode == "internal");
        assert_eq!(result["scope"], inspected["scope"]);
        assert_eq!(
            request(&f, &get("callback"), 200).await["iss"],
            payload["iss"]
        );
        assert!(request(&f, &get("revoke"), 200).await.is_null());
    }
    let after: i64 = sqlx::query_scalar(count)
        .fetch_one(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(after, before);
    f.close().await
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn scenarios_reproduce_protocol_status_and_do_not_consume_input_credentials() {
    let f = Instance::start().await;
    for mode in ["internal", "authorized"] {
        let route = |endpoint: &str, scenario: &str| {
            format!("?app_type={mode}&endpoint={endpoint}&scenario={scenario}")
        };
        let callback = request(&f, &route("callback", "denied"), 200).await;
        assert_eq!(callback["error"], "access_denied");
        assert!(callback.get("code").is_none());
        assert_eq!(
            request(&f, &route("callback", "login_required"), 200).await["error"],
            "login_required"
        );
        let denied = request(&f, &route("introspect", "denied"), 200).await;
        assert_eq!(denied, json!({"active":false}));
        let expired = request(&f, &route("introspect", "expired"), 200).await;
        assert_eq!(expired, json!({"active":false}));
        let grant = request(&f, &route("token", "denied"), 400).await;
        assert_eq!(grant["error"], "invalid_grant");
        assert_eq!(grant.get("dn7_reason").is_some(), mode == "internal");
        assert_eq!(
            request(&f, &route("token", "expired"), 400).await["error"],
            "invalid_grant"
        );
        assert_eq!(
            request(&f, &route("userinfo", "expired"), 401).await["error"],
            "invalid_token"
        );
        assert_eq!(
            request(&f, &route("userinfo", "denied"), 403).await["error"],
            "insufficient_scope"
        );
        for endpoint in ["token", "introspect", "revoke"] {
            assert_eq!(
                request(&f, &route(endpoint, "invalid_client"), 401).await["error"],
                "invalid_client"
            );
        }
    }
    for endpoint in ["groups", "access", "events"] {
        let query = format!("?app_type=internal&endpoint={endpoint}");
        request(&f, &query, 200).await;
        assert_eq!(
            request(&f, &format!("{query}&scenario=invalid_client"), 401).await["error"],
            "invalid_client"
        );
        for scenario in ["success", "empty", "denied", "invalid_client"] {
            request(
                &f,
                &format!("?app_type=authorized&endpoint={endpoint}&scenario={scenario}"),
                400,
            )
            .await;
        }
    }
    for err in ["consent_required", "interaction_required"] {
        assert_eq!(
            request(&f, &format!("?endpoint=callback&scenario={err}"), 200).await["error"],
            err
        );
    }
    for q in [
        "?scope=openid+groups",
        "?scope=profile",
        "?endpoint=invalid",
        "?app_type=internal&endpoint=events&scenario=empty",
        "?app_type=internal&endpoint=access&scenario=empty",
        "?app_type=internal&endpoint=access&user_id=unused",
        "?app_type=internal&endpoint=groups&client_secret=unused",
        "?app_type=internal&endpoint=events&token=unused",
        "?app_type=unknown",
        "?client_secret=unused",
        "?token=unused",
        "?scope=openid&scope=openid",
        "?scenario=unknown",
        "?endpoint=callback&scenario=expired",
    ] {
        let error = request(&f, q, 400).await;
        assert!(error["error"].is_string());
        assert!(!error.to_string().contains("unused"));
    }
    let r = f
        .router
        .clone()
        .oneshot(
            Request::get("/api/v1/mock")
                .header("authorization", "unused")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    for url in [
        "/.well-known/openid-configuration",
        "/oidc/.well-known/openid-configuration",
        "/api/v1/admin/apps",
    ] {
        let r = f
            .router
            .clone()
            .oneshot(Request::get(url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(!r.headers().contains_key("access-control-allow-origin"));
        assert!(!r.headers().contains_key("x-dn7-mock"));
        if url.contains("admin") {
            assert!(!r.status().is_success());
        }
    }
    f.close().await
}
