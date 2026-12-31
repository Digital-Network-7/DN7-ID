use super::*;
use axum::extract::RawForm;
#[path = "browser.rs"]
pub(crate) mod browser;

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct AuthRequest {
    client_id: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    code_challenge: String,
    scopes: Vec<String>,
    prompts: Vec<String>,
    max_age: Option<i64>,
    screen_hint: String,
    mode: Option<AppType>,
    watch: bool,
    version: i64,
    started: i64,
    embedded: bool,
    custom: bool,
    expected: Option<Uuid>,
    logout_family: Option<Uuid>,
}

impl AuthRequest {
    fn new(params: &Parameters, c: &Client) -> Self {
        let mode = c.app_type;
        let redirect = params.get("redirect_uri");
        Self {
            client_id: c.id.clone(),
            version: c.version,
            redirect_uri: redirect.to_string(),
            state: params.get("state").to_string(),
            nonce: params.get("nonce").to_string(),
            code_challenge: params.get("code_challenge").to_string(),
            screen_hint: if mode == AppType::Internal {
                params.get("screen_hint").to_string()
            } else {
                String::new()
            },
            mode: Some(mode),
            watch: mode == AppType::Internal && params.get("dn7_watch") == "true",
            started: Utc::now().timestamp_micros(),
            ..Default::default()
        }
    }
    fn kind(&self) -> &'static str {
        if self.custom {
            "browser-direct"
        } else if self.embedded {
            "browser-login"
        } else {
            "authorization"
        }
    }
    fn prompt(&self, value: &str) -> bool {
        self.prompts.iter().any(|p| p == value)
    }
    fn callback(&self, key: &str, value: &str, issuer: &str) -> Result<String> {
        let mut uri = Url::parse(&self.redirect_uri).map_err(|_| bad("回调地址无效"))?;
        let mut pairs = uri.query_pairs_mut();
        pairs.append_pair(key, value);
        if !self.state.is_empty() {
            pairs.append_pair("state", &self.state);
        }
        pairs.append_pair("iss", issuer);
        drop(pairs);
        Ok(uri.into())
    }

    fn validate(
        &mut self,
        params: &Parameters,
        c: &Client,
    ) -> std::result::Result<(), &'static str> {
        if ((self.custom || c.debug_parent.is_some()) && self.watch)
            || params.duplicate
            || !matches!(params.get("response_mode"), "" | "query")
        {
            return Err("invalid_request");
        }
        if params.has("request") {
            return Err("request_not_supported");
        }
        if params.has("request_uri") {
            return Err("request_uri_not_supported");
        }
        if params.has("registration") {
            return Err("registration_not_supported");
        }
        match params.get("response_type") {
            "code" => {}
            "" => return Err("invalid_request"),
            _ => return Err("unsupported_response_type"),
        }
        if self.state.is_empty() && c.app_type == AppType::Internal
            || self.state.len() > 1024
            || self.nonce.len() > 512
            || params.get("code_challenge_method") != "S256"
            || self.code_challenge.len() != 43
            || !self
                .code_challenge
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !matches!(self.screen_hint.as_str(), "" | "signup" | "login")
            || c.app_type == AppType::Internal
                && !matches!(params.get("dn7_watch"), "" | "true" | "false")
        {
            return Err("invalid_request");
        }
        self.prompts = params
            .get("prompt")
            .split_ascii_whitespace()
            .map(String::from)
            .collect();
        if self
            .prompts
            .iter()
            .any(|p| !matches!(p.as_str(), "none" | "login" | "consent" | "select_account"))
            || self.prompt("none") && self.prompts.len() != 1
        {
            return Err("invalid_request");
        }
        if params.has("max_age") {
            let raw = params.get("max_age");
            if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid_request");
            }
            self.max_age = Some(raw.parse::<i64>().map_err(|_| "invalid_request")?);
        }
        for scope in params.get("scope").split_ascii_whitespace() {
            let valid = match c.app_type {
                AppType::Internal if c.debug_parent.is_some() => DEBUG_SCOPES.contains(&scope),
                AppType::Internal => BASE.contains(&scope) || optional_scope(scope),
                AppType::Authorized => PUBLIC_SCOPES.contains(&scope),
            };
            if !valid {
                return Err("invalid_scope");
            }
            if !self.scopes.iter().any(|v| v == scope) {
                self.scopes.push(scope.to_owned());
            }
        }
        if !self.scopes.iter().any(|v| v == "openid") {
            return Err("invalid_scope");
        }
        if c.app_type == AppType::Authorized {
            return if c.required_scopes.iter().all(|k| self.scopes.contains(k)) {
                Ok(())
            } else {
                Err("invalid_scope")
            };
        }
        let defaults: &[&str] = if c.debug_parent.is_some() {
            &DEBUG_SCOPES
        } else {
            &BASE
        };
        for &scope in defaults {
            if !self.scopes.iter().any(|v| v == scope) {
                self.scopes.push(scope.to_owned());
            }
        }
        Ok(())
    }

    fn needs_verification(&self, me: &Viewer) -> bool {
        let verified = me.authenticated_at;
        if self.prompt("login") || self.max_age == Some(0) {
            return verified.timestamp_micros() < self.started;
        }
        self.max_age
            .is_some_and(|limit| Utc::now().signed_duration_since(verified).num_seconds() > limit)
    }
}

pub(super) async fn begin(
    S(s): S<State>,
    Extension(mode): Extension<AppType>,
    method: Method,
    h: HeaderMap,
    RawForm(bytes): RawForm,
) -> Result<Response> {
    s.authz_input(&h).await?;
    let params = Parameters::parse(&bytes)?;
    let c = s.client(params.get("client_id")).await.map_err(|e| {
        if e.0 == StatusCode::FORBIDDEN {
            bad("应用未登记")
        } else {
            e
        }
    })?;
    if c.app_type != mode {
        return Err(bad("此应用未在当前签发方登记"));
    }
    let issuer = mode.issuer(&s.cfg);
    let redirect = params.get("redirect_uri");
    if !c.callbacks.iter().any(|v| v == redirect) {
        return Err(bad("回调地址未登记"));
    }
    let mut q = AuthRequest::new(&params, &c);
    if q.state.len() > 1024 {
        return Err(bad("请求状态过长"));
    }
    if let Err(code) = q.validate(&params, &c) {
        return Ok(Redirect::to(&q.callback("error", code, &issuer)?).into_response());
    }
    if !c.enabled {
        return Ok(Redirect::to(&q.callback("error", "access_denied", &issuer)?).into_response());
    }
    s.authz_budget(&h).await?;
    if q.prompt("none") {
        // A top-level POST may omit SameSite=Lax cookies. Resume through a
        // one-use first-party GET, without ever rendering a consent page.
        if method == Method::POST && session::cookie(&s, &h, "session").is_none() {
            let key = s.public_ticket(&h, "resume", &json!(q), 90).await?;
            let prefix = if mode == AppType::Internal {
                "oauth"
            } else {
                "oidc"
            };
            return Ok(Redirect::to(&format!("/{prefix}/resume?request={key}")).into_response());
        }
        return silent(&s, &h, &q, &c).await;
    }
    let key = s.public_ticket(&h, "authorization", &json!(q), 600).await?;
    Ok(Redirect::to(&format!("/authorize?request={key}")).into_response())
}

async fn checked(s: &State, q: &AuthRequest) -> Result<Client> {
    let c = s.client(&q.client_id).await?;
    if q.started == 0
        || q.mode != Some(c.app_type)
        || !c.callbacks.contains(&q.redirect_uri)
        || c.version != q.version
        || !c.enabled
    {
        return Err(invalid_ticket());
    }
    Ok(c)
}

#[derive(Deserialize)]
pub(super) struct Resume {
    request: String,
}
pub(super) async fn resume(
    S(s): S<State>,
    Extension(mode): Extension<AppType>,
    h: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<Resume>,
) -> Result<Response> {
    let q: AuthRequest = serde_json::from_value(s.take("resume", &query.request).await?)?;
    if q.mode != Some(mode) || !q.prompt("none") {
        return Err(invalid_ticket());
    }
    let c = checked(&s, &q).await?;
    silent(&s, &h, &q, &c).await
}
fn watch_handle(s: &State, h: &HeaderMap, c: &Client) -> Result<(String, String)> {
    let browser = session::cookie(s, h, "watch")
        .map(str::to_string)
        .unwrap_or_else(opaque);
    // This opaque handle does not allocate any server-side state for a guest.
    let watch = s.seal(
        &format!("watch:v1:{}", c.id),
        &serde_json::to_vec(&(hash(&browser), Utc::now().timestamp()))?,
    )?;
    Ok((watch, browser))
}
async fn silent(s: &State, h: &HeaderMap, q: &AuthRequest, c: &Client) -> Result<Response> {
    if c.debug_parent.is_some() {
        return Ok(Redirect::to(&q.callback(
            "error",
            "interaction_required",
            &c.app_type.issuer(&s.cfg),
        )?)
        .into_response());
    }
    let result = process(s, h, q, c, None, &Value::Null).await?;
    let mut uri = Url::parse(field(&result, "redirect")).map_err(|_| busy())?;
    if q.watch
        && uri
            .query_pairs()
            .any(|(k, v)| k == "error" && v == "login_required")
        && result["watchable"] == true
    {
        let (watch, browser) = watch_handle(s, h, c)?;
        uri.query_pairs_mut().append_pair("dn7_watch", &watch);
        let mut response = Redirect::to(uri.as_str()).into_response();
        session::set_cookie(
            s,
            response.headers_mut(),
            "watch",
            &browser,
            WATCH_LIFE as i64,
        );
        return Ok(response);
    }
    Ok(Redirect::to(uri.as_str()).into_response())
}

pub(super) async fn authorize(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let request = required(&v, "request", 96)?;
    let payload = s
        .lookup("authorization", request, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    let q: AuthRequest = serde_json::from_value(payload)?;
    let c = checked(&s, &q).await?;
    if q.prompt("none") {
        return Err(invalid_ticket());
    }
    if flag(&v, "switch_account") {
        let me = s.viewer(&h).await?;
        if !flag(&v, "confirmed") || v["current"] != json!(me.current) {
            return Err(bad("请确认退出本浏览器的 DN7 ID 和内部应用后切换账号"));
        }
        s.close_session(&me.sid, "authorization.switch").await?;
        let mut response = Json(json!({"status":"login"})).into_response();
        session::set_cookie(&s, response.headers_mut(), "session", "", 0);
        return Ok(response);
    }
    Ok(Json(process(&s, &h, &q, &c, Some(request), &v).await?).into_response())
}

async fn process(
    s: &State,
    h: &HeaderMap,
    q: &AuthRequest,
    c: &Client,
    request: Option<&str>,
    v: &Value,
) -> Result<Value> {
    let issuer = c.app_type.issuer(&s.cfg);
    let reject = |reason: &str| -> Result<Value> {
        if q.embedded {
            return Ok(json!({"status":"denied"}));
        }
        Ok(json!({"status":"denied","redirect":q.callback("error",reason,&issuer)?}))
    };
    let uri = Url::parse(&q.redirect_uri).map_err(|_| invalid_ticket())?;
    let mut info = json!({"name":c.name,"product":c.product,"icon":c.icon,"description":c.description,
        "accent":c.accent,"app_type":c.app_type,"domain":uri.host_str(),
        "requires_email":c.required_scopes.iter().any(|v|v=="email")});
    if c.debug_parent.is_some() {
        info["debug"] = json!(true);
        info["callback"] = json!(q.redirect_uri);
    }
    let silent = q.prompt("none");
    let cancel = flag(v, "cancel");
    let mut me = match s.viewer(h).await {
        Ok(user) => user,
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => {
            if cancel {
                s.take(q.kind(), request.ok_or_else(invalid_ticket)?)
                    .await?;
                return reject("access_denied");
            }
            if silent {
                let mut res = reject("login_required")?;
                res["watchable"] =
                    json!(c.app_type == AppType::Internal && c.debug_parent.is_none());
                return Ok(res);
            }
            return Ok(json!({"status":"login","app":info,"screen_hint":q.screen_hint}));
        }
        Err(e) => return Err(e),
    };
    if v.get("current").is_some() && v["current"] != json!(me.current) {
        return Err(invalid_ticket());
    }
    if !cancel && q.prompt("select_account") && !flag(v, "selected") {
        return Ok(json!({"status":"select_account","app":info,"current":me.current}));
    }
    if cancel || !s.admits(c, me.id).await? {
        if let Some(key) = request {
            s.take(q.kind(), key).await?;
        }
        s.audit(
            Some(me.id),
            "authorization.denied",
            Some(&c.id),
            ip(h),
            json!({"reason":if cancel{"cancel"}else{"admission"}}),
        )
        .await?;
        return reject("access_denied");
    }
    if q.needs_verification(&me) {
        if silent {
            return reject("login_required");
        }
        if !v["verification"].is_object() {
            return Ok(json!({"status":"reauth","app":info,"current":me.current}));
        }
        account::fresh(s, h, &me, &v["verification"]).await?;
        me.authenticated_at=sqlx::query_scalar("UPDATE sessions se SET authenticated_at=clock_timestamp()
           FROM users u WHERE se.sid=$1 AND u.id=se.user_id AND u.auth_version=$2 AND se.expires_at>now()
           AND se.last_seen>now()-CASE WHEN se.remembered THEN interval '7 days' ELSE interval '30 minutes' END
           RETURNING se.authenticated_at")
            .bind(&me.sid).bind(me.auth_version).fetch_optional(&s.pool).await?.ok_or_else(unauth)?;
    }
    if c.debug_parent.is_some() && (!flag(v, "debug_confirm") || v["current"] != json!(me.current))
    {
        return Ok(json!({"status":"debug_confirm","app":info,"current":me.current}));
    }
    let grant = consent::Grant::read(s, c, me.id).await?;
    let needs = grant.needed(c, &q.scopes, q.prompt("consent"));
    let ask = grant.ask(c, &needs, q.prompt("consent"));
    let email_required = c.required_scopes.iter().any(|v| v == "email") && me.email.is_none();
    if silent && c.app_type == AppType::Authorized {
        return reject(if ask {
            "consent_required"
        } else {
            "interaction_required"
        });
    }
    if email_required {
        return Ok(json!({"status":"verify_email","app":info,"current":me.current}));
    }
    let selected = if ask {
        let key = request.ok_or_else(invalid_ticket)?;
        let context = json!({"current":me.current,"revision":grant.revision});
        if !v["approved"].is_array() {
            s.put("consent", key, &context, 600).await?;
            return Ok(
                json!({"status":"consent","app":info,"current":me.current,"scopes":needs,
                "required":c.required_scopes,"approved":grant.approved,"requested":q.scopes}),
            );
        }
        if v["current"] != json!(me.current)
            || s.lookup("consent", key, false).await?.as_ref() != Some(&context)
        {
            return Err(invalid_ticket());
        }
        let selected: Vec<String> = serde_json::from_value(v["approved"].clone())?;
        if selected.len() > needs.len()
            || selected
                .iter()
                .enumerate()
                .any(|(i, k)| !needs.contains(k) || selected[..i].contains(k))
        {
            return Err(bad("授权项超出请求范围"));
        }
        if c.required_scopes
            .iter()
            .any(|k| needs.contains(k) && !selected.contains(k))
        {
            s.take(q.kind(), key).await?;
            s.audit(
                Some(me.id),
                "authorization.denied",
                Some(&c.id),
                ip(h),
                json!({"reason":"required"}),
            )
            .await?;
            return reject("access_denied");
        }
        selected
    } else {
        if v["approved"].is_array() {
            return Err(bad("当前请求无需提交授权选项"));
        }
        needs.clone()
    };
    if let Some(key) = request {
        s.take(q.kind(), key).await?;
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query(
        "SELECT sid FROM sessions WHERE sid=$1 AND expires_at>now() AND last_seen>now()-
            CASE WHEN remembered THEN interval '7 days' ELSE interval '30 minutes' END FOR UPDATE",
    )
    .bind(&me.sid)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(unauth)?;
    // The runtime role can only read live_clients. Lock the versioned base row.
    sqlx::query(
        "SELECT c.id FROM clients c
          WHERE c.id=$1 AND c.version=$2 AND c.enabled
            AND EXISTS (SELECT FROM live_clients live WHERE live.id=c.id)
          FOR SHARE OF c",
    )
    .bind(&c.id)
    .bind(c.version)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid_ticket)?;
    let (final_grant, revision) = grant.record(&mut tx, c, me.id, &needs, &selected).await?;
    let sub = consent::subject(&mut tx, c, me.id).await?;
    // The session lock serializes changes to this binding. Reuse existing
    // rows during silent sign-in without generating a new tuple or WAL update.
    let binding: Uuid = sqlx::query_scalar(
        "WITH current_binding AS (
            SELECT binding FROM app_sessions WHERE sid=$1 AND client_id=$2
        ), created AS (
            INSERT INTO app_sessions(sid,client_id) SELECT $1,$2
            WHERE NOT EXISTS (SELECT FROM current_binding) RETURNING binding
        )
        SELECT binding FROM current_binding UNION ALL SELECT binding FROM created",
    )
    .bind(&me.sid)
    .bind(&c.id)
    .fetch_one(&mut *tx)
    .await?;
    let scopes: Vec<_> = q
        .scopes
        .iter()
        .filter(|k| {
            c.app_type == AppType::Internal || k.as_str() == "openid" || final_grant.contains(k)
        })
        .collect();
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'authorization',$2,$3,$4)",
    )
    .bind(me.id)
    .bind(&c.id)
    .bind(ip(h))
    .bind(json!({"scopes":scopes,"app_type":c.app_type,"confirmed":ask}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let code = s
        .ticket(
            "code",
            &json!({"id":c.id,"version":c.version,"sid":me.sid,"redirect":q.redirect_uri,
        "mode":c.app_type,"sub":sub,"revision":revision,
        "challenge":q.code_challenge,"nonce":q.nonce,"scopes":scopes,"binding":binding,
        "auth_time":me.authenticated_at.timestamp()}),
            90,
        )
        .await?;
    if q.embedded {
        return Ok(json!({"code":code}));
    }
    Ok(json!({"status":"redirect","redirect":q.callback("code",&code,&issuer)?}))
}
