//! Internal applications only. The parent receives an opaque receipt, never
//! credentials, session identifiers, authorization codes or bearer tokens.
use super::*;
use axum::extract::Query;

#[path = "direct.rs"]
mod direct;
#[path = "signout.rs"]
mod signout;
const SIGNOUT: &str = "browser-signout";
const DIRECT: &str = "browser-direct";
const LOGIN: &str = "browser-login";
const LOGOUT: &str = "browser-logout";
const RECEIPT: &str = "browser-result";

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/app/browser", post(start))
        .route("/api/v1/app/browser/result", post(finish))
        .route("/api/v1/auth/silent", post(silent_login).options(preflight))
        .route(
            "/api/v1/auth/direct",
            post(direct::formal).options(preflight),
        )
        .route(
            "/api/v1/auth/direct/logout",
            post(signout::confirm).options(preflight),
        )
        .route("/api/v1/auth/direct/local", post(direct::local))
        .route("/.well-known/webauthn", get(direct::origins))
        .route("/api/v1/embed/login", post(login))
        .route("/api/v1/embed/logout", post(logout))
}

fn parent(s: &State, callback: &str) -> Result<String> {
    let url = Url::parse(callback).map_err(|_| denied())?;
    let host = url.domain().ok_or_else(denied)?;
    let origin = url.origin().ascii_serialization();
    if url.scheme() != "https"
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !url.username().is_empty()
        || url.password().is_some()
        || !(host == "dn7.cn" || host.ends_with(".dn7.cn"))
        || host == "id.dn7.cn"
        || origin == s.cfg.issuer
    {
        return Err(denied());
    }
    Ok(origin)
}

fn origin(s: &State, h: &HeaderMap) -> Result<String> {
    let raw = head(h, "origin");
    if h.get_all("origin").iter().count() != 1 || parent(s, raw)? != raw {
        return Err(denied());
    }
    Ok(raw.to_owned())
}

fn caller(s: &State, h: &HeaderMap) -> Result<String> {
    let o = origin(s, h)?;
    if !matches!(head(h, "sec-fetch-site"), "" | "same-site")
        || !matches!(head(h, "sec-fetch-dest"), "" | "empty")
    {
        return Err(denied());
    }
    Ok(o)
}

// Expose only the generic upgrade message to an accepted first-party
// origin. Ticket and session errors remain subject to their usual checks.
fn sdk_upgrade(v: &Value, o: &str) -> Result<Option<Response>> {
    if v["sdk"] == "dn7-id-browser"
        && v["protocol"] == 1
        && v["sdk_version"] == env!("CARGO_PKG_VERSION")
    {
        return Ok(None);
    }
    let mut response = Error(
        StatusCode::BAD_REQUEST,
        "sdk_required",
        "请刷新页面后使用最新版 DN7 ID SDK",
    )
    .into_response();
    cors(&mut response, o)?;
    Ok(Some(response))
}

fn cors(r: &mut Response, o: &str) -> Result<()> {
    let h = r.headers_mut();
    h.insert(
        "access-control-allow-origin",
        HeaderValue::from_str(o).map_err(|_| denied())?,
    );
    h.insert(
        "access-control-allow-credentials",
        HeaderValue::from_static("true"),
    );
    h.append("vary", HeaderValue::from_static("Origin"));
    Ok(())
}

async fn preflight(S(s): S<State>, h: HeaderMap) -> Result<Response> {
    let o = origin(&s, &h)?;
    if head(&h, "access-control-request-method") != "POST"
        || !head(&h, "access-control-request-headers").eq_ignore_ascii_case("content-type")
    {
        return Err(denied());
    }
    // Preflight contains no request body or credentials. The POST also
    // requires a client-authenticated ticket bound to this exact origin.
    let mut r = StatusCode::NO_CONTENT.into_response();
    cors(&mut r, &o)?;
    let headers = r.headers_mut();
    headers.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("POST"),
    );
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert("access-control-max-age", HeaderValue::from_static("300"));
    Ok(r)
}

async fn app(s: &State, h: &HeaderMap, params: &Parameters, allow_debug: bool) -> Result<Client> {
    if params.duplicate || params.has("client_secret") || params.has("client_id") {
        return Err(bad("请使用 HTTP Basic 验证内部应用"));
    }
    if allow_debug {
        authenticate_for(s, h, &FormData::default(), AppType::Internal).await
    } else {
        authenticate(s, h, &FormData::default()).await
    }
}

async fn start(S(s): S<State>, h: HeaderMap, RawForm(bytes): RawForm) -> Result<Json<Value>> {
    let p = Parameters::parse(&bytes)?;
    let custom = match p.get("ui") {
        "" | "frame" => false,
        "custom" if matches!(p.get("action"), "login" | "logout") => true,
        _ => return Err(bad("不支持的操作")),
    };
    let c = app(&s, &h, &p, custom && p.get("action") == "login").await?;
    let redirect = p.get("redirect_uri");
    if !c.callbacks.iter().any(|r| r == redirect) {
        return Err(denied());
    }
    let debug = c.debug_parent.is_some();
    let o = if debug && clients::local_callback(redirect) {
        Url::parse(redirect)
            .map_err(|_| denied())?
            .origin()
            .ascii_serialization()
    } else if debug {
        return Err(denied());
    } else {
        parent(&s, redirect)?
    };
    if p.has("origin") && p.get("origin") != o {
        return Err(denied());
    }
    s.authz_step(&h, "issuance").await?;
    s.rate("browser-start", &c.id, 180, 60).await?;
    let action = p.get("action");
    let mut q = AuthRequest::new(&p, &c);
    q.embedded = true;
    q.custom = custom;
    let kind = match action {
        "login" => {
            if q.nonce.is_empty() || p.has("token") || p.has("prompt") || p.has("max_age") {
                return Err(bad("小窗登录需提供 nonce 且不接受自定义交互参数"));
            }
            q.validate(&p, &c)
                .map_err(|_| bad("请检查登录请求和 PKCE 参数"))?;
            q.kind()
        }
        "logout" => {
            signout::bind(&s, &c, &p, &mut q).await?;
            if custom { SIGNOUT } else { LOGOUT }
        }
        _ => return Err(bad("不支持的操作")),
    };
    let ttl = if kind == SIGNOUT { 60 } else { 300 };
    let request = s.public_ticket(&h, kind, &json!(q), ttl).await?;
    if custom {
        return Ok(Json(
            json!({"action":action,"ui":"custom","request":request,"origin":o,"debug":debug,"expires_in":ttl}),
        ));
    }
    Ok(Json(json!({"action":action,"request":request,"origin":o,
        "frame":format!("{}/embed/{action}?request={request}",s.cfg.issuer)})))
}

async fn load(s: &State, kind: &str, key: &str) -> Result<(AuthRequest, String)> {
    if key.len() != 43 || !verifier(key) {
        return Err(invalid_ticket());
    }
    let q: AuthRequest = serde_json::from_value(
        s.lookup(kind, key, false)
            .await?
            .ok_or_else(invalid_ticket)?,
    )?;
    if !q.embedded
        || q.custom
        || q.mode != Some(AppType::Internal)
        || q.expected.is_some() != (kind == LOGOUT)
    {
        return Err(invalid_ticket());
    }
    let origin = parent(s, &q.redirect_uri)?;
    Ok((q, origin))
}

// Resolve the permitted icon origin from a live, server-issued request.
// Never interpolate user-supplied URL parameters into the CSP.
pub(crate) async fn page_sources(
    s: &State,
    uri: &axum::http::Uri,
) -> Result<(Option<String>, Option<String>)> {
    let kind = match uri.path() {
        "/embed/login" => LOGIN,
        "/embed/logout" => LOGOUT,
        "/authorize" => "authorization",
        _ => return Err(denied()),
    };
    let Query(resume) = Query::<Resume>::try_from_uri(uri).map_err(|_| invalid_ticket())?;
    if resume.request.len() != 43 || !verifier(&resume.request) {
        return Err(invalid_ticket());
    }
    let (q, frame) = if kind == "authorization" {
        let data = s
            .lookup(kind, &resume.request, false)
            .await?
            .ok_or_else(invalid_ticket)?;
        (serde_json::from_value(data)?, None)
    } else {
        let (q, origin) = load(s, kind, &resume.request).await?;
        (q, Some(origin))
    };
    let c = checked(s, &q).await?;
    let icon = c
        .icon
        .as_deref()
        .and_then(|raw| Url::parse(raw).ok())
        .filter(|url| {
            url.scheme() == "https"
                && url.domain().is_some_and(|domain| {
                    domain
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
                })
        })
        .map(|url| url.origin().ascii_serialization());
    Ok((frame, icon))
}

async fn issue(s: &State, q: &AuthRequest, key: &str, result: Value) -> Result<Value> {
    let receipt = s
        .ticket(
            RECEIPT,
            &json!({"client":q.client_id,"version":q.version,
        "request":hash(key),"custom":q.custom,"result":result}),
            60,
        )
        .await?;
    Ok(json!({"status":"complete","receipt":receipt}))
}

async fn complete(s: &State, q: &AuthRequest, key: &str, reply: Value) -> Result<Value> {
    if let Some(code) = reply["code"].as_str() {
        return issue(
            s,
            q,
            key,
            json!({"action":"login","state":q.state,"iss":s.cfg.issuer,"code":code}),
        )
        .await;
    }
    Ok(reply)
}

async fn silent_login(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    let o = caller(&s, &h)?;
    if let Some(r) = sdk_upgrade(&v, &o)? {
        return Ok(r);
    }
    let key = required(&v, "request", 43)?;
    let (mut q, bound) = load(&s, LOGIN, key).await?;
    if o != bound {
        return Err(denied());
    }
    s.authz_step(&h, "silent").await?;
    let c = checked(&s, &q).await?;
    q.prompts.push("none".into());
    let reply = process(&s, &h, &q, &c, Some(key), &Value::Null).await?;
    let mut response = if reply["watchable"] == true {
        let mut result = json!({"status":"login_required"});
        let mut headers = HeaderMap::new();
        if q.watch {
            let (watch, browser) = watch_handle(&s, &h, &c)?;
            result["dn7_watch"] = json!(watch);
            session::set_cookie(&s, &mut headers, "watch", &browser, WATCH_LIFE as i64);
        }
        (headers, Json(result)).into_response()
    } else if reply["code"].is_string() {
        Json(complete(&s, &q, key, reply).await?).into_response()
    } else {
        let status = if reply["status"] == "denied" {
            "access_denied"
        } else {
            "interaction_required"
        };
        Json(json!({"status":status})).into_response()
    };
    cors(&mut response, &o)?;
    Ok(response)
}

async fn login(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let key = required(&v, "request", 43)?;
    let (q, o) = load(&s, LOGIN, key).await?;
    s.authz_step(&h, "login").await?;
    let c = checked(&s, &q).await?;
    let reply = process(&s, &h, &q, &c, Some(key), &v).await?;
    let mut out = complete(&s, &q, key, reply).await?;
    out["origin"] = json!(o);
    Ok(Json(out))
}

async fn logout(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    let key = required(&v, "request", 43)?;
    let (q, o) = load(&s, LOGOUT, key).await?;
    let c = checked(&s, &q).await?;
    let me = s.viewer(&h).await?;
    if Some(me.current) != q.expected {
        return Err(denied());
    }
    if !flag(&v, "confirmed") {
        return Ok(
            Json(json!({"status":"confirm","origin":o,"app":c.name,"current":me.current}))
                .into_response(),
        );
    }
    if v["current"] != json!(me.current) {
        return Err(denied());
    }
    s.take(LOGOUT, key).await?;
    s.close_session(&me.sid, "logout").await?;
    let mut out = issue(&s, &q, key, json!({"action":"logout","ended":true})).await?;
    out["status"] = json!("done");
    out["ended"] = json!(true);
    out["origin"] = json!(o);
    let mut response = Json(out).into_response();
    session::set_cookie(&s, response.headers_mut(), "session", "", 0);
    Ok(response)
}

async fn finish(S(s): S<State>, h: HeaderMap, RawForm(bytes): RawForm) -> Result<Json<Value>> {
    let p = Parameters::parse(&bytes)?;
    let c = app(&s, &h, &p, true).await?;
    let (key, receipt) = (p.get("request"), p.get("receipt"));
    if key.len() != 43 || receipt.len() != 43 {
        return Err(invalid_ticket());
    }
    let data = s
        .lookup(RECEIPT, receipt, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    if (c.debug_parent.is_some() && !flag(&data, "custom"))
        || data["client"] != c.id
        || data["version"] != c.version
        || data["request"] != hash(key)
    {
        return Err(invalid_ticket());
    }
    let mut verified = s.take(RECEIPT, receipt).await?;
    Ok(Json(verified["result"].take()))
}
