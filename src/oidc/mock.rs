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
    json!({"id":"d8d7cffa-77ad-4c9a-9f5e-530ff7cac10a","code":"demo","name":"示例身份组"})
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
    let app_only = matches!(endpoint, "groups" | "access" | "events");
    if app_only && !internal {
        return Err(bad("此接口仅用于内部应用"));
    }
    let mut scopes = Vec::new();
    for value in get("scope", "openid profile").split_ascii_whitespace() {
        let allowed = if internal {
            BASE.contains(&value) || optional_scope(value)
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
        for value in BASE {
            if !scopes.contains(&value) {
                scopes.push(value);
            }
        }
    }
    let scenario = get("scenario", "success");
    // A reserved issuer makes example identities distinct even in local testing.
    let (issuer, client, sub) = if internal {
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
        ("groups", "success") => json!({"items":[
            {"id":"2ee3a313-e37e-4cfe-a6cf-9ae38639d394","code":"admin","name":"管理员"},
            demo_group()
        ]}),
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
        ("token", "success") => {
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
        ("userinfo", "success") => {
            let mut body = json!({"sub":sub});
            if scopes.contains(&"profile") {
                body["nickname"] = json!("示例用户");
                body["picture"] = json!(format!("{origin}/mark.svg"));
            }
            if internal {
                body["id"] = json!(10002);
                body["preferred_username"] = json!("dn7_demo");
                body["mfa_enabled"] = json!(true);
                body["groups"] = json!([demo_group()]);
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
        ("introspect", "success") => {
            let mut body = json!({"active":true,"iss":issuer,"client_id":client,"sub":sub,
                "token_type":"Bearer","exp":now+900,"scope":scopes.join(" ")});
            if internal {
                body["groups"] = json!([demo_group()]);
                body["sid"] = json!(SESSION);
            }
            body
        }
        ("introspect", "denied") if internal => json!({"active":false,"error":"access_denied"}),
        ("introspect", "denied" | "expired") => json!({"active":false}),
        ("revoke", "success") => return Ok(StatusCode::OK.into_response()),
        (_, "invalid_client")
            if app_only || matches!(endpoint, "token" | "introspect" | "revoke") =>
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
    async fn directory_is_sorted_and_includes_groups_outside_the_users_memberships() {
        let directory = internal("endpoint=groups").await;
        let items = directory["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["code"], "admin");
        assert_eq!(items[1]["code"], "demo");
        assert_eq!(
            internal("endpoint=userinfo").await["groups"],
            json!([items[1]])
        );
        for item in items {
            assert_eq!(item.as_object().unwrap().len(), 3);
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
