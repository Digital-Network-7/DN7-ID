//! Custom sign-in for first-party sites. A server-authenticated browser
//! request authorizes exactly one registered origin and no account APIs.
use super::*;
use std::collections::BTreeSet;

// Choose a fixed server-side purpose for budget evidence. Do not let a
// client-supplied action relabel a login or registration endpoint.
fn direct_operation(v: &Value, debug: bool) -> Result<&'static str> {
    match field(v, "step") {
        "begin" if !debug => Ok("direct"),
        "register" | "register_email" => Ok("direct-register"),
        "login" | "mail_check" => Ok("direct-login"),
        "second" if v.get("recovery_code").is_none() => Ok("direct-login"),
        "passkey_start" | "passkey_finish" if !debug => Ok("direct-login"),
        "verify" | "solve" => match field(v, "action") {
            "login" => Ok("direct-login"),
            "register" => Ok("direct-register"),
            _ => Err(bad("不支持的操作")),
        },
        _ => Err(bad("不支持的操作")),
    }
}

struct Flow {
    q: AuthRequest,
    c: Client,
    key: String,
    origin: String,
}

impl Flow {
    async fn load(s: &State, h: &HeaderMap, v: &Value, local: bool) -> Result<Self> {
        let key = required(v, "request", 43)?;
        if !verifier(key) {
            return Err(invalid_ticket());
        }
        s.authz_input(h).await?;
        let q: AuthRequest = serde_json::from_value(
            s.lookup(DIRECT, key, false)
                .await?
                .ok_or_else(invalid_ticket)?,
        )?;
        if !q.custom || !q.embedded || q.expected.is_some() || q.mode != Some(AppType::Internal) {
            return Err(invalid_ticket());
        }
        let c = checked(s, &q).await?;
        if local != c.debug_parent.is_some() {
            return Err(denied());
        }
        let origin = if local {
            if !clients::local_callback(&q.redirect_uri) {
                return Err(denied());
            }
            Url::parse(&q.redirect_uri)
                .map_err(|_| denied())?
                .origin()
                .ascii_serialization()
        } else {
            parent(s, &q.redirect_uri)?
        };
        Ok(Self {
            q,
            c,
            key: key.to_owned(),
            origin,
        })
    }

    fn bind(&self, h: &mut HeaderMap) -> Result<()> {
        h.insert(
            "x-dn7-direct",
            HeaderValue::from_str(&hash(&self.key)).map_err(|_| denied())?,
        );
        h.insert(
            "x-dn7-login-origin",
            HeaderValue::from_str(&self.origin).map_err(|_| denied())?,
        );
        h.insert(
            "x-dn7-app",
            HeaderValue::from_str(&self.c.id).map_err(|_| denied())?,
        );
        Ok(())
    }

    async fn start(&self, s: &State, h: &HeaderMap, current: Option<Uuid>) -> Result<Value> {
        let confirmation = match current {
            Some(id) => json!({"current":id,"debug_confirm":self.c.debug_parent.is_some()}),
            None => Value::Null,
        };
        let reply = process(s, h, &self.q, &self.c, Some(&self.key), &confirmation).await?;
        // Never pass the internal authorization response or a viewer to JS.
        if reply["code"].is_string() {
            return complete(s, &self.q, &self.key, reply).await;
        }
        Ok(match field(&reply, "status") {
            "login" if current.is_none() => {
                json!({"status":"login","hint":session::remembered_name(s,h).await?,
                "mail":s.cfg.smtp.is_some(),"contract":s.cfg.contract})
            }
            "denied" => json!({"status":"access_denied"}),
            _ => json!({"status":"official_required"}),
        })
    }

    async fn resume(&self, s: &State, h: &HeaderMap, v: &Value) -> Result<Value> {
        let me = s.viewer(h).await?;
        let key = required(v, "resume", 43)?;
        let data = s
            .lookup("direct-resume", key, false)
            .await?
            .ok_or_else(invalid_ticket)?;
        if data["sid"] != me.sid || data["flow"] != hash(&self.key) {
            return Err(denied());
        }
        s.authz_step(h, "direct").await?;
        s.take("direct-resume", key).await?;
        self.start(s, h, Some(me.current)).await
    }

    async fn dispatch(&self, mut s: State, h: HeaderMap, mut v: Value) -> Result<Response> {
        let debug = self.c.debug_parent.is_some();
        let step = field(&v, "step").to_owned();
        if step == "continue" {
            return Ok(Json(self.resume(&s, &h, &v).await?).into_response());
        }
        s.authz_step(&h, direct_operation(&v, debug)?).await?;
        let response = match step.as_str() {
            "begin" if !debug => {
                return Ok(Json(self.start(&s, &h, None).await?).into_response());
            }
            "verify" => {
                auth::guest(&s, &h).await?;
                if debug {
                    v["conditional"] = json!(false);
                }
                return risk::verify::start(S(s), h, Json(v)).await;
            }
            "solve" => return Ok(risk::verify::solve(S(s), h, Json(v)).await?.into_response()),
            "register_email" => {
                return Ok(risk::registration::send(S(s), h, Json(v))
                    .await?
                    .into_response());
            }
            "passkey_start" if !debug => {
                return Ok(security::login_start(S(s), h, Json(v))
                    .await?
                    .into_response());
            }
            "login" => auth::login(S(s), h, Json(v)).await?,
            "register" => auth::register(S(s), h, Json(v)).await?,
            "second" if v.get("recovery_code").is_none() => auth::second(S(s), h, Json(v)).await?,
            "mail_check" => auth::mail_check(S(s), h, Json(v)).await?,
            "passkey_finish" if !debug => {
                restrict_passkey(&mut s, &self.origin, &v)?;
                security::login_finish(S(s), h, Json(v)).await?
            }
            _ => return Err(bad("不支持的操作")),
        };
        // Even if the first-party login response grows new user fields,
        // only these continuation handles can leave the identity service.
        let (parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, 8192).await.map_err(|_| busy())?;
        let data: Value = serde_json::from_slice(&bytes)?;
        let result = match field(&data, "status") {
            "second" | "mail_check" => json!({"status":data["status"],"ticket":data["ticket"]}),
            "signed_in" => json!({"status":"signed_in","resume":data["resume"]}),
            "official_required" => json!({"status":"official_required"}),
            _ => return Err(denied()),
        };
        let mut answer = Json(result).into_response();
        for cookie in parts.headers.get_all("set-cookie") {
            answer.headers_mut().append("set-cookie", cookie.clone());
        }
        Ok(answer)
    }
}

pub(super) async fn formal(
    S(s): S<State>,
    mut h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let caller = caller(&s, &h)?;
    if let Some(r) = sdk_upgrade(&v, &caller)? {
        return Ok(r);
    }
    let flow = Flow::load(&s, &h, &v, false).await?;
    if caller != flow.origin {
        return Err(denied());
    }
    flow.bind(&mut h)?;
    for (name, key) in [
        ("x-dn7-language", "language"),
        ("x-dn7-timezone", "timezone"),
    ] {
        if let Some(value) = v[key].as_str().filter(|v| v.len() <= 64)
            && let Ok(header) = HeaderValue::from_str(value)
        {
            h.insert(name, header);
        }
    }
    let mut response = flow
        .dispatch(s, h, v)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    cors(&mut response, &caller)?;
    Ok(response)
}

fn restrict_passkey(s: &mut State, origin: &str, v: &Value) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = URL_SAFE_NO_PAD
        .decode(field(&v["credential"]["response"], "clientDataJSON"))
        .map_err(|_| denied())?;
    let client: Value = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    // URL-based authenticators may serialize an empty path as a single "/".
    let asserted = field(&client, "origin");
    if asserted.strip_suffix('/').unwrap_or(asserted) != origin
        || client.get("crossOrigin").is_some_and(|v| v != false)
        || client.get("topOrigin").is_some()
    {
        return Err(denied());
    }
    // The signature, RP ID, challenge, UV and authenticator counters are
    // verified by the existing library. This verifier lives for one call.
    let issuer = Url::parse(&s.cfg.issuer).map_err(|_| denied())?;
    let related = Url::parse(origin).map_err(|_| denied())?;
    s.webauthn = Arc::new(
        WebauthnBuilder::new(issuer.host_str().ok_or_else(denied)?, &issuer)
            .map_err(|_| denied())?
            .rp_name("DN7 ID")
            .append_allowed_origin(&related)
            .build()
            .map_err(|_| denied())?,
    );
    Ok(())
}

pub(super) async fn origins(S(s): S<State>, h: HeaderMap) -> Result<Response> {
    s.rate("webauthn-origins", network(&h), 120, 60).await?;
    let callbacks: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT unnest(callbacks) FROM live_clients
        WHERE app_type='internal' AND debug_parent IS NULL",
    )
    .fetch_all(&s.pool)
    .await?;
    let origins = callbacks
        .iter()
        .filter_map(|url| parent(&s, url).ok())
        .collect::<BTreeSet<_>>();
    Ok((
        [("access-control-allow-origin", "*")],
        Json(json!({"origins":origins})),
    )
        .into_response())
}

// A local HTTPS app is cross-site. Only a top-level ID page can approve
// the exact local callback and use the real Lax cookie. No local CORS.
pub(super) async fn local(
    S(s): S<State>,
    mut h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let flow = Flow::load(&s, &h, &v, true).await?;
    flow.bind(&mut h)?;
    let step = field(&v, "step");
    if step == "review" {
        s.authz_step(&h, "direct").await?;
        let current = current_session(&s, &h).await?;
        let mut headers = HeaderMap::new();
        let dev = risk::device(&s, &h).unwrap_or_else(|| {
            let cookie = risk::token(&s);
            session::set_cookie(&s, &mut headers, "device", &cookie, 90 * 86400);
            risk::tag(&s, "device", &cookie)
        });
        let bind = risk::bind(&s, &h, &dev);
        let ticket = s
            .public_ticket(
                &h,
                "direct-review",
                &json!({"bind":bind,"current":current}),
                300,
            )
            .await?;
        return Ok((
            headers,
            Json(json!({"name":flow.c.name,"callback":flow.q.redirect_uri,
            "origin":flow.origin,"ticket":ticket,"signed_in":current.is_some()})),
        )
            .into_response());
    }
    let bind = risk::binding(&s, &h)?;
    if step == "approve" {
        let key = required(&v, "ticket", 43)?;
        let review = s
            .lookup("direct-review", key, false)
            .await?
            .ok_or_else(invalid_ticket)?;
        let current = current_session(&s, &h).await?;
        if review["bind"] != bind || review["current"] != json!(current) {
            return Err(denied());
        }
        s.authz_step(&h, "direct").await?;
        s.take("direct-review", key).await?;
        if current.is_some() {
            return Ok(Json(flow.start(&s, &h, current).await?).into_response());
        }
        let permit = s.ticket("direct-local", &json!(bind), 300).await?;
        return Ok(Json(
            json!({"status":"login","permit":permit,"mail":s.cfg.smtp.is_some(),
            "contract":s.cfg.contract,"hint":session::remembered_name(&s,&h).await?}),
        )
        .into_response());
    }
    let permit = required(&v, "permit", 43)?;
    if s.lookup("direct-local", permit, false).await? != Some(json!(bind)) {
        return Err(denied());
    }
    flow.dispatch(s, h, v).await
}

async fn current_session(s: &State, h: &HeaderMap) -> Result<Option<Uuid>> {
    match s.viewer(h).await {
        Ok(me) => Ok(Some(me.current)),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admission_uses_the_dispatch_operation() {
        for (step, action, expected) in [
            ("register", "login", "direct-register"),
            ("register_email", "login", "direct-register"),
            ("login", "register", "direct-login"),
            ("verify", "register", "direct-register"),
            ("solve", "login", "direct-login"),
            ("begin", "login", "direct"),
        ] {
            assert_eq!(
                direct_operation(&json!({"step":step,"action":action}), false).unwrap(),
                expected
            );
        }
        for v in [
            json!({"step":"solve","action":"unknown"}),
            json!({"step":"begin"}),
            json!({"step":"second","recovery_code":"test"}),
            json!({"step":"passkey_start"}),
        ] {
            assert!(direct_operation(&v, true).is_err());
        }
    }
}
