use super::*;
use axum::extract::RawForm;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};

// An internal application can initiate sign-out. Only the browser holding
// the matching DN7 ID session can confirm it.
pub(super) async fn request(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let a = bearer(&s, &h).await?;
    a.require_scope("logout")?;
    if !matches!(field(&v, "scope"), "" | "global") {
        return Err(bad("内部应用统一退出，请前往 DN7 ID 确认"));
    }
    s.public_ticket_budget(&h, "end-session", Some(&a.me))
        .await?;
    let key = s
        .ticket(
            "end-session",
            &json!({"client":a.client.id,"version":a.client.version,
        "expected":[a.me.current,a.me.id.to_string()],"target":"","state":""}),
            300,
        )
        .await?;
    Ok(Json(
        json!({"status":"confirm","url":format!("{}/logout/confirm?request={key}",s.cfg.issuer)}),
    ))
}

#[derive(Deserialize)]
struct Hint {
    aud: String,
    sub: String,
    sid: Uuid,
    iat: i64,
    exp: i64,
}
fn invalid_hint() -> Error {
    bad("退出请求中的身份信息无效")
}
fn check_hint(cfg: &Config, raw: &str) -> Result<Hint> {
    let header = jsonwebtoken::decode_header(raw).map_err(|_| invalid_hint())?;
    if header.alg != Algorithm::RS256 || header.typ.as_deref() != Some("JWT") {
        return Err(invalid_hint());
    }
    let kid = header.kid.ok_or_else(invalid_hint)?;
    let key = cfg
        .public_keys()
        .into_iter()
        .find(|jwk| jwk["kid"] == kid)
        .ok_or_else(invalid_hint)?;
    let public = DecodingKey::from_rsa_components(field(&key, "n"), field(&key, "e"))
        .map_err(|_| invalid_hint())?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&cfg.issuer]);
    validation.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
    // The audience is matched to the registered client below. A signed ID
    // token can predate its live browser session's expiry.
    validation.validate_aud = false;
    validation.validate_exp = false;
    let hint = jsonwebtoken::decode::<Hint>(raw, &public, &validation)
        .map_err(|_| invalid_hint())?
        .claims;
    let now = Utc::now().timestamp();
    if hint.iat > now + 60
        || hint.exp < hint.iat
        || hint.iat < now - 31 * 86400
        || hint.aud.is_empty()
    {
        return Err(invalid_hint());
    }
    Ok(hint)
}

pub(super) async fn ended_hint(s: &State, app: &str, raw: &str) -> Result<Uuid> {
    if raw.len() > 8192 {
        return Err(invalid_token());
    }
    let cfg = s.cfg.clone();
    let raw = raw.to_owned();
    let hint = tokio::task::spawn_blocking(move || check_hint(&cfg, &raw))
        .await
        .map_err(|_| invalid_token())??;
    if hint.aud != app {
        return Err(invalid_token());
    }
    Ok(hint.sid)
}

pub(super) async fn start(
    S(s): S<State>,
    h: HeaderMap,
    RawForm(encoded): RawForm,
) -> Result<Response> {
    s.authz_input(&h).await?;
    let p = Parameters::parse(&encoded)?;
    if p.duplicate || p.get("state").len() > 1024 {
        return Err(bad("退出参数无效"));
    }
    let mut client = p.get("client_id").to_string();
    let mut expected = None;
    if p.has("id_token_hint") {
        let cfg = s.cfg.clone();
        let raw = p.get("id_token_hint").to_owned();
        let hint = tokio::task::spawn_blocking(move || check_hint(&cfg, &raw))
            .await
            .map_err(|_| busy())??;
        if !client.is_empty() && client != hint.aud {
            return Err(invalid_hint());
        }
        client = hint.aud;
        expected = Some((hint.sid, hint.sub));
    }
    let target = p.get("post_logout_redirect_uri");
    let mut version = 0;
    if !client.is_empty() {
        let app = s.client(&client).await?;
        if app.app_type != AppType::Internal
            || app.debug_parent.is_some()
            || !app.enabled
            || !target.is_empty() && !app.logout_callbacks.iter().any(|u| u == target)
        {
            return Err(bad("退出回调地址未登记"));
        }
        version = app.version;
    } else if !target.is_empty() {
        return Err(bad("退出回调缺少应用标识"));
    }
    s.public_ticket_budget(&h, "end-session", None).await?;
    let ticket = s
        .ticket(
            "end-session",
            &json!({"client":client,"version":version,
        "expected":expected,"target":target,"state":p.get("state")}),
            300,
        )
        .await?;
    Ok(Redirect::to(&format!("/logout/confirm?request={ticket}")).into_response())
}

// The first-party confirmation runs after navigation, including for a cross-site POST.
pub(super) async fn confirm(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let ticket = required(&v, "request", 96)?;
    let data = s
        .lookup("end-session", ticket, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    let client = field(&data, "client");
    let target = field(&data, "target");
    let mut app = String::new();
    if !client.is_empty() {
        let c = s.client(client).await?;
        if c.app_type != AppType::Internal
            || c.debug_parent.is_some()
            || !c.enabled
            || data["version"] != c.version
            || !target.is_empty() && !c.logout_callbacks.iter().any(|u| u == target)
        {
            return Err(invalid_ticket());
        }
        app = c.name;
    }
    let mut user = match s.viewer(&h).await {
        Ok(me) => Some(me),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => None,
        Err(e) => return Err(e),
    };
    // A valid hint can name a session already ended before the site
    // returned. Never clear an unrelated current browser cookie.
    if !data["expected"].is_null()
        && !user
            .as_ref()
            .is_some_and(|me| data["expected"] == json!([me.current, me.id.to_string()]))
    {
        let sid = Uuid::parse_str(data["expected"][0].as_str().ok_or_else(invalid_hint)?)
            .map_err(|_| invalid_hint())?;
        let previous: Option<String> = sqlx::query_scalar("SELECT sid FROM sessions WHERE ref=$1")
            .bind(sid)
            .fetch_optional(&s.pool)
            .await?;
        if let Some(key) = previous {
            match s.session_by_hash(&key).await {
                Ok(_) => return Err(conflict("退出请求不属于当前浏览器的登录会话")),
                Err(e) if e.0 == StatusCode::UNAUTHORIZED => (),
                Err(e) => return Err(e),
            }
        }
        user = None;
    }
    if let Some(me) = &user {
        if !flag(&v, "confirmed") {
            return Ok(
                Json(json!({"status":"confirm","app":app,"current":me.current})).into_response(),
            );
        }
        if v["current"] != json!(me.current) {
            return Err(conflict("登录状态已变更，请重新操作"));
        }
    }
    let redirect = if target.is_empty() {
        "/".into()
    } else {
        let mut url = Url::parse(target).map_err(|_| invalid_ticket())?;
        if !field(&data, "state").is_empty() {
            url.query_pairs_mut()
                .append_pair("state", field(&data, "state"));
        }
        url.to_string()
    };
    s.take("end-session", ticket).await?;
    if let Some(me) = &user {
        s.close_session(&me.sid, "logout").await?;
    }
    let mut response =
        Json(json!({"status":"done","redirect":redirect,"ended":user.is_some()})).into_response();
    if user.is_some() {
        session::set_cookie(&s, response.headers_mut(), "session", "", 0);
    }
    Ok(response)
}

pub(crate) async fn logout_token(
    cfg: &Arc<Config>,
    client: &str,
    uid: i64,
    sid: Uuid,
    event: Uuid,
) -> Result<String> {
    let now = Utc::now().timestamp();
    tokens::sign(cfg,json!({"iss":cfg.issuer,"aud":client,"sub":uid.to_string(),"sid":sid,
        "iat":now,"exp":now+120,"jti":event,"events":{"http://schemas.openid.net/event/backchannel-logout":{}}}),
        "logout+jwt").await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn signing_rollover_and_logout_notification() -> anyhow::Result<()> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local/tmp");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("sign-test-{}.json", Uuid::new_v4()));
        Config::initialize(&path)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let load = || {
            Config::local_files(
                &path,
                String::new(),
                String::new(),
                "http://localhost:17170".into(),
            )
            .map(Arc::new)
        };
        let first = load()?;
        assert_eq!(first.public_keys().len(), 1);
        assert!(Config::rotate_signing(&path, true).is_err());
        Config::rotate_signing(&path, false)?;
        let staged = load()?;
        assert_eq!(staged.kid, first.kid);
        assert_eq!(staged.public_keys().len(), 2);
        let sid = Uuid::new_v4();
        let jti = Uuid::new_v4();
        let token = logout_token(&staged, "test-app", 12345, sid, jti)
            .await
            .unwrap();
        Config::rotate_signing(&path, true)?;
        let promoted = load()?;
        assert_ne!(promoted.kid, first.kid);
        let keys = promoted.public_keys();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], staged.public_keys()[1]);
        assert_eq!(keys[1], first.public_keys()[0]);
        assert!(
            keys.iter()
                .all(|key| key.get("d").is_none() && key.get("p").is_none())
        );
        let key = DecodingKey::from_rsa_components(field(&keys[1], "n"), field(&keys[1], "e"))?;
        let mut policy = Validation::new(Algorithm::RS256);
        policy.set_issuer(&[&promoted.issuer]);
        policy.set_audience(&["test-app"]);
        let verified = jsonwebtoken::decode::<Value>(&token, &key, &policy)?;
        assert_eq!(verified.header.kid.as_ref(), Some(&first.kid));
        assert_eq!(verified.header.typ.as_deref(), Some("logout+jwt"));
        let data = verified.claims;
        assert_eq!(data["sid"], json!(sid));
        assert_eq!(data["jti"], json!(jti));
        assert_eq!(data["sub"], "12345");
        assert!(data.get("nonce").is_none());
        assert_eq!(
            data["events"]["http://schemas.openid.net/event/backchannel-logout"],
            json!({})
        );
        let fresh = logout_token(&promoted, "test-app", 12345, sid, Uuid::new_v4())
            .await
            .unwrap();
        let new_key = DecodingKey::from_rsa_components(field(&keys[0], "n"), field(&keys[0], "e"))?;
        assert_eq!(
            jsonwebtoken::decode::<Value>(&fresh, &new_key, &policy)?
                .header
                .kid
                .as_ref(),
            Some(&promoted.kid)
        );
        Ok(())
    }
}
