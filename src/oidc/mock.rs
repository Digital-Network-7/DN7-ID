//! Public response samples. This is not an authorization server or a proxy.
//! No callback is fetched, no JWT is produced, and no grant or session is used.
use super::*;
use axum::extract::RawQuery;

const SUBJECT: &str = "5c0799e7-9845-4308-a546-d4eb58900aba";
const SESSION: &str = "79faab30-b003-4164-9ebe-281c1c9a06dc";

pub(super) async fn sample(
    S(s): S<State>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let mut res = if headers.contains_key("authorization") {
        bad("示例接口无需认证，请移除 Authorization 请求头").into_response()
    } else {
        example(raw.as_deref().unwrap_or_default(), &s.cfg.issuer)
            .unwrap_or_else(IntoResponse::into_response)
    };
    // A simulated invalid_client must never open a password prompt.
    let h = res.headers_mut();
    h.remove("www-authenticate");
    h.insert("x-dn7-mock", HeaderValue::from_static("true"));
    // Only these fixed, anonymous GET samples are readable from other origins.
    h.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    h.insert(
        "access-control-expose-headers",
        HeaderValue::from_static("X-DN7-Mock"),
    );
    res
}

fn demo_group() -> Value {
    json!({"id":"d8d7cffa-77ad-4c9a-9f5e-530ff7cac10a","name":"示例身份组"})
}

const ADMIN_ID: &str = "2ee3a313-e37e-4cfe-a6cf-9ae38639d394";
fn admin_group() -> Value {
    json!({"id":ADMIN_ID,"name":"系统管理员"})
}

fn operator_group() -> Value {
    json!({"id":"729d8252-b0f6-4bbb-a2bf-07e368514213","name":"DN7-ID 管理员"})
}

fn internal_claims(body: &mut Value, scenario: &str) {
    let groups = match scenario {
        "system_admin" => json!([admin_group(), demo_group()]),
        "operator" => json!([operator_group(), demo_group()]),
        _ => json!([demo_group()]),
    };
    set_identity_claims(body, groups, scenario == "system_admin");
}

fn example(raw: &str, origin: &str) -> Result<Response> {
    if raw.len() > 512 {
        return Err(bad("示例请求过长"));
    }
    let p = Parameters::parse(raw.as_bytes())?;
    if p.duplicate
        || p.pairs
            .keys()
            .any(|k| !matches!(k.as_str(), "app_type" | "endpoint" | "scenario" | "scope"))
    {
        return Err(bad(
            "仅支持 app_type、endpoint、scenario 和 scope，请勿发送凭据",
        ));
    }
    let get = |key, default| p.pairs.get(key).map(String::as_str).unwrap_or(default);
    let internal = match get("app_type", "authorized") {
        "authorized" => false,
        "internal" => true,
        _ => return Err(bad("请选择有效的应用类型")),
    };
    let endpoint = get("endpoint", "userinfo");
    let app_only = matches!(
        endpoint,
        "preflight"
            | "groups"
            | "access"
            | "events"
            | "browser"
            | "direct"
            | "receipt"
            | "sdk"
            | "signout"
    );
    if app_only && !internal {
        return Err(bad("此接口仅用于内部应用"));
    }
    let scenario = get("scenario", "success");
    let debug = scenario == "debug";
    if (debug || matches!(scenario, "operator" | "system_admin")) && !internal {
        return Err(bad("此接口仅用于内部应用"));
    }
    let base: &[&str] = if debug { &DEBUG_SCOPES } else { &BASE };
    let mut scopes = Vec::new();
    for value in get("scope", "openid profile").split_ascii_whitespace() {
        let allowed = if internal {
            base.contains(&value) || !debug && optional_scope(value)
        } else {
            PUBLIC_SCOPES.contains(&value)
        };
        if !allowed {
            return Err(bad("当前应用类型不支持此范围"));
        }
        if !scopes.contains(&value) {
            scopes.push(value);
        }
    }
    if !app_only && !scopes.contains(&"openid") {
        return Err(bad("需要 openid 范围"));
    }
    if internal && !app_only {
        for &value in base {
            if !scopes.contains(&value) {
                scopes.push(value);
            }
        }
    }
    // A reserved issuer makes example identities distinct even in local testing.
    let (issuer, client, sub) = if debug {
        ("https://id.example.invalid", "dn7_demo_debug", "10002")
    } else if internal {
        ("https://id.example.invalid", "dn7_demo_internal", "10002")
    } else {
        (
            "https://id.example.invalid/oidc",
            "dn7_demo_authorized",
            SUBJECT,
        )
    };
    let now = Utc::now().timestamp();
    let result = match (endpoint, scenario) {
        ("browser", "success" | "debug") => json!({"action":"login","ui":"custom","debug":debug,
            "request":"mock_browser_request","expires_in":300,"origin":if debug{"https://localhost:8443"}else{"https://app.example.invalid"}}),
        ("sdk", "success") => json!({"status":"complete"}),
        (
            "sdk",
            "login_required" | "verify" | "second" | "mail_check" | "official_required" | "pending"
            | "session_changed" | "local_only",
        ) => json!({"status":scenario}),
        ("sdk", "already_ended") => json!({"status":"complete","reason":"already_ended"}),
        ("sdk", "denied") => json!({"status":"access_denied"}),
        ("signout", "success") => json!({"action":"logout","ended":true,"reason":"signed_out"}),
        ("signout", "already_ended") => {
            json!({"action":"logout","ended":true,"reason":"already_ended"})
        }
        ("signout", "session_changed") => {
            json!({"action":"logout","ended":false,"reason":"session_changed"})
        }
        ("signout", "expired") => return Err(invalid_ticket()),
        ("direct", "success") => json!({"status":"complete","receipt":"mock_one_time_receipt"}),
        ("direct", "login_required") => {
            json!({"status":"login","hint":null,"mail":true,"contract":"demo"})
        }
        ("direct", "verify") => {
            json!({"stage":"click","ticket":"mock_check","email_required":false})
        }
        ("direct", "second" | "mail_check") => {
            json!({"status":scenario,"ticket":"mock_verification"})
        }
        ("direct", "official_required") => json!({"status":"official_required"}),
        ("direct", "denied") => json!({"status":"access_denied"}),
        ("direct" | "receipt", "expired") => return Err(invalid_ticket()),
        ("receipt", "success") => {
            json!({"action":"login","state":"mock_state","iss":issuer,"code":"mock_code"})
        }
        ("preflight", "success" | "mismatch") => json!({"environment_matches":true,
            "redirect_uri_matches":scenario=="success","webhook_matches":scenario=="success",
            "post_logout_redirect_uri_matches":true,"backchannel_logout_uri_matches":true}),
        ("groups", "success") => json!({"items":[admin_group(), operator_group(),demo_group()]}),
        ("groups", "empty") => json!({"items":[]}),
        ("access", "success" | "denied") => json!({"allowed":scenario == "success"}),
        ("events", "success") => json!({"items":[
            {"id":"e4c7d334-9b38-46c5-8677-b7f0386135cf","type":"groups.changed",
             "user_id":10002,"at":"2025-01-02T00:00:00Z","data":{}},
            {"id":"b32a9a4b-e39e-43cb-95ab-b84c40e551ab","type":"access.changed",
             "user_id":10002,"at":"2025-01-02T00:01:00Z","data":{}}
        ]}),
        ("callback", scenario) => {
            let mut fields = json!({"iss":issuer,"state":"mock_state"});
            match scenario {
                "success" => fields["code"] = json!("mock_code"),
                "denied" => fields["error"] = json!("access_denied"),
                "login_required" => fields["error"] = json!("login_required"),
                "consent_required" | "interaction_required" if !internal => {
                    fields["error"] = json!(scenario)
                }
                _ => return Err(bad("回调不支持该场景")),
            }
            fields
        }
        ("token", "success" | "debug") => {
            let mut body = json!({"access_token":"mock_access_token","id_token":"mock_id_token",
                "token_type":"Bearer","expires_in":900,"scope":scopes.join(" ")});
            if internal {
                body["refresh_token"] = json!("mock_refresh_token");
            }
            body
        }
        ("id_token", "success") => {
            let mut body = json!({"iss":issuer,"aud":client,"sub":sub,"iat":now,"auth_time":now,
                "exp":now+300,"nonce":"mock_nonce"});
            if internal {
                body["sid"] = json!(SESSION);
            }
            body
        }
        ("userinfo", "success" | "operator" | "system_admin" | "debug") => {
            let mut body = json!({"sub":sub});
            if scopes.contains(&"profile") {
                body["nickname"] = json!("示例用户");
                body["picture"] = json!(format!("{origin}/mark.svg"));
            }
            if internal {
                body["id"] = json!(10002);
                body["preferred_username"] = json!("dn7_demo");
                body["mfa_enabled"] = json!(true);
                internal_claims(&mut body, scenario);
            }
            if internal || scopes.contains(&"email") {
                body["email_verified"] = json!(true);
            }
            if scopes.contains(&"email") {
                body["email"] = json!("demo@example.invalid");
            }
            if scopes.contains(&"registered") {
                body["registered_at"] = json!("2025-01-01T00:00:00Z");
            }
            body
        }
        ("introspect", "success" | "operator" | "system_admin" | "debug") => {
            let mut body = json!({"active":true,"iss":issuer,"client_id":client,"sub":sub,
                "token_type":"Bearer","exp":now+900,"scope":scopes.join(" ")});
            if internal {
                internal_claims(&mut body, scenario);
                body["sid"] = json!(SESSION);
            }
            body
        }
        ("introspect", "denied" | "expired") => json!({"active":false}),
        ("revoke", "success") => return Ok(StatusCode::OK.into_response()),
        (_, "invalid_client")
            if (app_only && endpoint != "direct")
                || matches!(endpoint, "token" | "introspect" | "revoke") =>
        {
            return Err(invalid_client());
        }
        ("token", "denied") if internal => {
            return Err(Error(
                StatusCode::BAD_REQUEST,
                "grant_access_denied",
                "当前账号没有此应用的访问权限",
            ));
        }
        ("token", "expired" | "denied") => return Err(invalid_grant()),
        ("userinfo", "expired") => return Err(invalid_token()),
        ("userinfo", "denied") => {
            return Err(Error(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "当前账号没有此应用的访问权限",
            ));
        }
        _ => return Err(bad("请选择匹配的接口和场景")),
    };
    Ok(Json(result).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn custom_samples_are_inert_and_first_party_only() {
        for endpoint in ["browser", "direct", "receipt"] {
            assert!(example(&format!("app_type=authorized&endpoint={endpoint}"), "").is_err());
            let value = internal(&format!("endpoint={endpoint}")).await;
            for field in [
                "access_token",
                "user",
                "id_token",
                "password",
                "permit",
                "resume",
            ] {
                assert!(value.get(field).is_none());
            }
        }
        let request = internal("endpoint=browser&scenario=debug").await;
        assert_eq!(request["debug"], true);
        assert_eq!(request["ui"], "custom");
        let result = internal("endpoint=direct&scenario=success").await;
        assert_eq!(result["status"], "complete");
        assert!(result["receipt"].as_str().unwrap().starts_with("mock_"));
        for scenario in [
            "second",
            "mail_check",
            "login_required",
            "official_required",
        ] {
            assert!(
                internal(&format!("endpoint=direct&scenario={scenario}"))
                    .await
                    .get("status")
                    .is_some()
            )
        }
        assert_eq!(internal("endpoint=receipt").await["code"], "mock_code");
        assert!(example("app_type=internal&endpoint=direct&password=ignored", "").is_err());
    }

    #[tokio::test]
    async fn signout_and_sdk_simulations_are_inert_and_private_to_internal_guides() {
        for endpoint in ["sdk", "signout"] {
            assert!(example(&format!("app_type=authorized&endpoint={endpoint}"), "").is_err());
            for scenario in ["success", "session_changed", "already_ended"] {
                let data = internal(&format!("endpoint={endpoint}&scenario={scenario}")).await;
                for field in [
                    "token",
                    "access_token",
                    "receipt",
                    "request",
                    "user",
                    "sid",
                    "password",
                    "id_token",
                ] {
                    assert!(data.get(field).is_none())
                }
            }
        }
        assert_eq!(
            internal("endpoint=sdk&scenario=pending").await["status"],
            "pending"
        );
        assert_eq!(
            internal("endpoint=signout&scenario=session_changed").await["ended"],
            false
        );
    }

    async fn internal(query: &str) -> Value {
        let res = example(
            &format!("app_type=internal&{query}"),
            "https://id.example.invalid",
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn preflight_sample_has_no_live_identity_or_configuration() {
        for (scenario, good) in [("success", true), ("mismatch", false)] {
            let sample = internal(&format!("endpoint=preflight&scenario={scenario}")).await;
            assert_eq!(
                sample,
                json!({"environment_matches":true,"redirect_uri_matches":good,
                "webhook_matches":good,"post_logout_redirect_uri_matches":true,"backchannel_logout_uri_matches":true})
            );
        }
        assert!(
            example(
                "app_type=authorized&endpoint=preflight",
                "https://id.example.invalid"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn role_samples_match_membership_and_never_apply_to_authorized_apps() {
        for (scenario, admin, system_admin) in [
            ("success", false, false),
            ("operator", true, false),
            ("system_admin", true, true),
        ] {
            for endpoint in ["userinfo", "introspect"] {
                let sample = internal(&format!("endpoint={endpoint}&scenario={scenario}")).await;
                assert_eq!(sample["is_system_admin"], system_admin);
                assert!(sample.get("super_admin").is_none());
                assert!(sample.get("admin").is_none());
                assert_eq!(
                    sample["groups"][0]["name"],
                    if system_admin {
                        "系统管理员"
                    } else if admin {
                        "DN7-ID 管理员"
                    } else {
                        "示例身份组"
                    }
                );
                assert_eq!(
                    sample["groups"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|g| g["id"] == ADMIN_ID),
                    system_admin
                );
                if admin {
                    assert!(
                        example(&format!("endpoint={endpoint}&scenario={scenario}"), "").is_err()
                    );
                }
            }
        }
        for endpoint in [
            "id_token", "groups", "events", "access", "callback", "revoke",
        ] {
            assert!(
                example(
                    &format!("app_type=internal&endpoint={endpoint}&scenario=admin"),
                    ""
                )
                .is_err()
            );
            assert!(
                example(
                    &format!("app_type=internal&endpoint={endpoint}&scenario=debug"),
                    ""
                )
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn debug_sample_uses_its_own_client_and_read_only_scopes() {
        let debug = internal("endpoint=introspect&scenario=debug").await;
        assert_eq!(debug["scope"], "openid profile groups");
        assert_eq!(
            debug["scope"],
            internal("endpoint=token&scenario=debug").await["scope"]
        );
        assert_ne!(
            debug["client_id"],
            internal("endpoint=introspect").await["client_id"]
        );
        let user = internal("endpoint=userinfo&scenario=debug").await;
        assert!(user.get("email").is_none());
        assert_eq!(user["is_system_admin"], false);
        for key in [
            "logout",
            "email",
            "registered",
            "profile.write",
            "contacts.read",
        ] {
            assert!(
                example(
                    &format!("app_type=internal&scenario=debug&scope=openid+{key}"),
                    ""
                )
                .is_err()
            );
        }
        assert!(example("app_type=authorized&scenario=debug", "").is_err());
    }

    #[tokio::test]
    async fn directory_is_sorted_and_includes_groups_outside_the_users_memberships() {
        let directory = internal("endpoint=groups").await;
        let items = directory["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["id"], ADMIN_ID);
        assert_eq!(items[0]["name"], "系统管理员");
        assert_eq!(items[1]["name"], "DN7-ID 管理员");
        assert_eq!(
            internal("endpoint=userinfo").await["groups"],
            json!([items[2]])
        );
        for item in items {
            assert_eq!(item.as_object().unwrap().len(), 2);
            assert!(item.get("code").is_none());
            assert!(Uuid::parse_str(item["id"].as_str().unwrap()).is_ok());
            assert!(!item["name"].as_str().unwrap().is_empty());
        }
        assert_ne!(items[0]["id"], items[1]["id"]);
        assert_eq!(internal("endpoint=groups&scope=").await, directory);
        assert_eq!(
            internal("endpoint=groups&scenario=empty").await,
            json!({"items":[]})
        );
    }

    #[tokio::test]
    async fn offline_access_checks_return_only_a_boolean_without_user_scopes() {
        assert_eq!(internal("endpoint=access").await, json!({"allowed":true}));
        assert_eq!(
            internal("endpoint=access&scenario=denied&scope=").await,
            json!({"allowed":false})
        );
    }

    #[tokio::test]
    async fn events_use_the_polling_envelope_and_empty_change_payloads() {
        let response = internal("endpoint=events").await;
        assert_eq!(internal("endpoint=events&scope=").await, response);
        let items = response["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_ne!(items[0]["id"], items[1]["id"]);
        for (item, kind) in items.iter().zip(["groups.changed", "access.changed"]) {
            assert!(Uuid::parse_str(item["id"].as_str().unwrap()).is_ok());
            assert!(DateTime::parse_from_rfc3339(item["at"].as_str().unwrap()).is_ok());
            assert_eq!(item["type"], kind);
            assert_eq!(item["user_id"], 10002);
            assert_eq!(item["data"], json!({}));
        }
    }
}
