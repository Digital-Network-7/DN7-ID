//! Authorization code flow for registered DN7 server-side clients.
use crate::*;
use crate::{
    clients::{AppType, Client},
    session::Viewer,
};
use axum::{
    Extension, Form,
    extract::{Path, State as S},
    response::Redirect,
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
mod authorization;
pub(crate) use authorization::browser::page_sources;
mod consent;
mod logout;
mod mock;
mod tokens;
pub(crate) use logout::logout_token;
use sqlx::{FromRow, Row, postgres::PgRow};
pub(crate) use tokens::sign as sign_service;
use url::Url;

fn invalid_client() -> Error {
    Error(StatusCode::UNAUTHORIZED, "invalid_client", "应用认证失败")
}
fn invalid_grant() -> Error {
    Error(StatusCode::BAD_REQUEST, "invalid_grant", "请重新授权")
}
fn invalid_token() -> Error {
    Error(StatusCode::UNAUTHORIZED, "invalid_token", "当前授权已失效")
}
fn verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
const DEBUG_SCOPES: [&str; 3] = ["openid", "profile", "groups"];
const BASE: [&str; 4] = ["openid", "profile", "groups", "logout"];
pub(crate) fn optional_scope(scope: &str) -> bool {
    matches!(
        scope,
        "email" | "registered" | "profile.write" | "contacts.read"
    )
}

// Reject ambiguous client identities before constructing a callback.
#[derive(Default)]
struct Parameters {
    pairs: std::collections::HashMap<String, String>,
    duplicate: bool,
}
impl Parameters {
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        if raw.len() > 32 * 1024 {
            return Err(bad("协议请求过长"));
        }
        for (k, v) in url::form_urlencoded::parse(raw) {
            if out.pairs.contains_key(k.as_ref()) {
                if matches!(
                    k.as_ref(),
                    "client_id" | "redirect_uri" | "state" | "post_logout_redirect_uri"
                ) {
                    return Err(bad("身份或回调参数重复"));
                }
                out.duplicate = true;
            }
            out.pairs.insert(k.into_owned(), v.into_owned());
        }
        Ok(out)
    }
    fn get(&self, k: &str) -> &str {
        self.pairs.get(k).map(String::as_str).unwrap_or("")
    }
    fn has(&self, k: &str) -> bool {
        self.pairs.contains_key(k)
    }
}

const PUBLIC_SCOPES: [&str; 4] = ["openid", "profile", "email", "registered"];
async fn discovery(S(s): S<State>, Extension(mode): Extension<AppType>) -> Json<Value> {
    let issuer = mode.issuer(&s.cfg);
    let root = match mode {
        AppType::Internal => format!("{issuer}/oauth"),
        AppType::Authorized => issuer.clone(),
    };
    let methods = ["client_secret_basic", "client_secret_post"];
    let mut doc = json!({
        "issuer":issuer,"authorization_endpoint":format!("{root}/authorize"),
        "token_endpoint":format!("{root}/token"),"userinfo_endpoint":format!("{root}/userinfo"),
        "jwks_uri":format!("{root}/jwks"),"introspection_endpoint":format!("{root}/introspect"),
        "revocation_endpoint":format!("{root}/revoke"),"response_types_supported":["code"],
        "id_token_signing_alg_values_supported":["RS256"],"response_modes_supported":["query"],
        "token_endpoint_auth_methods_supported":methods,"revocation_endpoint_auth_methods_supported":methods,
        "introspection_endpoint_auth_methods_supported":methods,"request_uri_parameter_supported":false,
        "request_parameter_supported":false,"claims_parameter_supported":false,
        "authorization_response_iss_parameter_supported":true,"code_challenge_methods_supported":["S256"]
    });
    let mut claims = vec![
        "sub",
        "aud",
        "exp",
        "iat",
        "iss",
        "nonce",
        "auth_time",
        "nickname",
        "picture",
        "email",
        "email_verified",
        "registered_at",
    ];
    match mode {
        AppType::Internal => {
            doc["end_session_endpoint"] = json!(format!("{issuer}/logout"));
            doc["dn7_application_token_endpoint"] = json!(format!("{issuer}/api/v1/app/token"));
            doc["dn7_service_discovery_endpoint"] =
                json!(format!("{issuer}/api/v1/app/applications"));
            doc["dn7_application_dpop_signing_alg_values_supported"] = json!(["ES256"]);
            doc["backchannel_logout_supported"] = json!(true);
            doc["backchannel_logout_session_supported"] = json!(true);
            doc["subject_types_supported"] = json!(["public"]);
            doc["grant_types_supported"] = json!(["authorization_code", "refresh_token"]);
            doc["scopes_supported"] = json!([
                "openid",
                "profile",
                "email",
                "groups",
                "registered",
                "profile.write",
                "contacts.read",
                "logout"
            ]);
            claims.extend([
                "preferred_username",
                "groups",
                "mfa_enabled",
                "sid",
                "id",
                "is_system_admin",
            ]);
        }
        AppType::Authorized => {
            doc["subject_types_supported"] = json!(["pairwise"]);
            doc["grant_types_supported"] = json!(["authorization_code"]);
            doc["scopes_supported"] = json!(PUBLIC_SCOPES);
        }
    }
    doc["claims_supported"] = json!(claims);
    Json(doc)
}
async fn jwks(S(s): S<State>) -> Json<Value> {
    Json(json!({"keys":s.cfg.public_keys()}))
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct FormData {
    client_id: String,
    client_secret: String,
    code: String,
    redirect_uri: String,
    code_verifier: String,
    grant_type: String,
    token: String,
    activity: bool,
    event_id: String,
    result: String,
    watch: String,
    refresh_token: String,
}
async fn credentials(s: &State, h: &HeaderMap, f: &FormData) -> Result<(String, String)> {
    if s.network_count("app-failures", network(h)).await? >= 120 {
        return Err(slow());
    }
    let (id, secret) = if h.contains_key("authorization") {
        let (scheme, value) = head(h, "authorization")
            .split_once(' ')
            .ok_or_else(invalid_client)?;
        if !scheme.eq_ignore_ascii_case("basic") || h.get_all("authorization").iter().count() != 1 {
            return Err(invalid_client());
        }
        if !f.client_secret.is_empty() {
            return Err(invalid_client());
        }
        let basic = String::from_utf8(STANDARD.decode(value).map_err(|_| invalid_client())?)
            .map_err(|_| invalid_client())?;
        let (id, key) = basic.split_once(':').ok_or_else(invalid_client)?;
        let decode = |part: &str| {
            percent_encoding::percent_decode_str(&part.replace('+', " "))
                .decode_utf8()
                .map(|s| s.into_owned())
                .map_err(|_| invalid_client())
        };
        (decode(id)?, decode(key)?)
    } else {
        (f.client_id.clone(), f.client_secret.clone())
    };
    if id.is_empty()
        || id.len() > 96
        || !(32..=128).contains(&secret.len())
        || (!f.client_id.is_empty() && f.client_id != id)
    {
        return Err(invalid_client());
    }
    Ok((id, secret))
}

pub(crate) async fn service_credentials(s: &State, h: &HeaderMap) -> Result<(String, String)> {
    credentials(s, h, &FormData::default()).await
}
async fn authenticate(s: &State, h: &HeaderMap, f: &FormData) -> Result<Client> {
    let c = authenticate_for(s, h, f, AppType::Internal).await?;
    if c.debug_parent.is_some() {
        return Err(invalid_client());
    }
    Ok(c)
}
async fn authenticate_for(s: &State, h: &HeaderMap, f: &FormData, mode: AppType) -> Result<Client> {
    let (id, secret) = credentials(s, h, f).await?;
    match s.client(&id).await {
        Ok(c) if c.app_type == mode && c.enabled && c.credentials.verify(&secret) => Ok(c),
        Err(e) if e.0 != StatusCode::FORBIDDEN => Err(e),
        _ => {
            s.rate("app-failures", ip(h), 120, 60).await?;
            Err(invalid_client())
        }
    }
}

// The caller selects only enabled clients of the expected type in the same
// statement as the decision, retaining the client row even on denial.
async fn verify_client_row(
    s: &State,
    h: &HeaderMap,
    row: Option<PgRow>,
    secret: &str,
) -> Result<PgRow> {
    match row {
        Some(row) if clients::ClientCredentials::from_row(&row)?.verify(secret) => Ok(row),
        _ => {
            s.rate("app-failures", ip(h), 120, 60).await?;
            Err(invalid_client())
        }
    }
}

// Read the system flag and effective memberships from the same snapshot.
fn set_identity_claims(data: &mut Value, groups: Value, system_admin: bool) {
    data["is_system_admin"] = json!(system_admin);
    data["groups"] = groups;
}

struct Access {
    system_admin: bool,
    client: Client,
    me: Viewer,
    scopes: Vec<String>,
    groups: Value,
    subject: String,
    picture_ref: Uuid,
}
impl Access {
    fn has(&self, p: &str) -> bool {
        self.scopes.iter().any(|s| s == p)
    }
    fn require_scope(&self, name: &str) -> Result<()> {
        if self.has(name) {
            Ok(())
        } else {
            Err(Error(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "未授予此操作所需的权限",
            ))
        }
    }
    fn claims(mut self, cfg: &Config) -> Value {
        let u = &self.me;
        let mut data = json!({"sub":self.subject});
        match self.client.app_type {
            AppType::Internal => {
                data["id"] = json!(u.id);
                data["preferred_username"] = json!(u.username);
                data["nickname"] = json!(u.nickname);
                data["picture"] = json!(u.avatar);
                data["email_verified"] = json!(u.email.is_some());
                data["mfa_enabled"] = json!(u.totp_enabled);
                set_identity_claims(&mut data, self.groups.take(), self.system_admin);
            }
            AppType::Authorized => {
                if self.has("profile") {
                    data["nickname"] = json!(u.nickname);
                    if u.avatar.is_some() {
                        data["picture"] =
                            json!(format!("{}/oidc/picture/{}", cfg.issuer, self.picture_ref));
                    }
                }
            }
        }
        if self.has("email") {
            data["email_verified"] = json!(u.email.is_some());
            if u.email.is_some() || self.client.app_type == AppType::Internal {
                data["email"] = json!(u.email)
            }
        }
        if self.has("registered") {
            data["registered_at"] = json!(u.created_at)
        }
        data
    }
}

// The opaque picture reference identifies one short-lived grant. Looking it
// up here only permits serving the image, never a general bearer operation.
async fn access(
    s: &State,
    mode: AppType,
    digest: Option<String>,
    picture: Option<Uuid>,
    userinfo: bool,
) -> Result<Access> {
    let row = sqlx::query(
        "SELECT t.client_id,t.sid,t.family,c.version,u.system_admin,admission.required,admission.matched,
       CASE WHEN $4 AND c.app_type='internal' THEN dn7_effective_groups(se.user_id) END AS groups,
       CASE WHEN c.app_type='internal' THEN se.user_id::text ELSE p.subject::text END AS subject,
       ARRAY(SELECT scope FROM unnest(t.scopes) AS scope
             WHERE c.app_type='internal' OR scope='openid' OR scope=ANY(g.approved)) AS effective
       FROM access_tokens t JOIN sessions se ON se.sid=t.sid
       JOIN live_clients c ON c.id=t.client_id
       JOIN users u ON u.id=se.user_id
       JOIN grants g ON g.client_id=t.client_id AND g.user_id=se.user_id AND g.revoked_at IS NULL
       LEFT JOIN pairwise_subjects p ON p.user_id=se.user_id AND p.sector=c.sector
       LEFT JOIN LATERAL dn7_admission_counts(c.id,se.user_id) AS admission ON c.app_type='authorized'
       WHERE (t.digest=$1 OR t.family=$3) AND c.app_type=$2 AND t.expires_at>now()
         AND (c.app_type='internal' OR p.subject IS NOT NULL)
         AND c.required_scopes <@ t.scopes AND c.required_scopes <@ g.approved",
    )
    .bind(digest)
    .bind(mode)
    .bind(picture)
    .bind(userinfo)
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(invalid_token)?;
    let id: String = row.get("client_id");
    let sid: String = row.get("sid");
    let (client, me) = tokio::try_join!(s.client(&id), s.session_by_hash(&sid))?;
    if client.app_type != mode
        || client.version != row.try_get::<i64, _>("version")?
        || !client.enabled
        || client.required_scopes.iter().any(|p| p == "email") && me.email.is_none()
    {
        return Err(invalid_token());
    }
    if mode == AppType::Authorized
        && !rules::admit(
            &client.policy,
            row.try_get("required")?,
            row.try_get("matched")?,
        )
    {
        return Err(Error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "当前账号没有此应用的访问权限",
        ));
    }
    Ok(Access {
        system_admin: row.try_get("system_admin")?,
        client,
        me,
        groups: if userinfo && mode == AppType::Internal {
            row.try_get("groups")?
        } else {
            Value::Null
        },
        scopes: row.try_get("effective")?,
        subject: row.try_get("subject")?,
        picture_ref: row.try_get("family")?,
    })
}
async fn bearer(s: &State, h: &HeaderMap) -> Result<Access> {
    let a = bearer_for(s, h, AppType::Internal, false).await?;
    if a.client.debug_parent.is_some() {
        return Err(Error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "未授予此操作所需的权限",
        ));
    }
    Ok(a)
}
async fn bearer_for(s: &State, h: &HeaderMap, mode: AppType, userinfo: bool) -> Result<Access> {
    if !h.contains_key("authorization") {
        return Err(Error(StatusCode::UNAUTHORIZED, "", "需要访问令牌"));
    }
    let (scheme, token) = head(h, "authorization")
        .split_once(' ')
        .ok_or_else(invalid_token)?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || h.get_all("authorization").iter().count() != 1
        || token.len() != 43
    {
        return Err(invalid_token());
    }
    access(s, mode, Some(hash(token)), None, userinfo)
        .await
        .map_err(|e| {
            if e.0 == StatusCode::UNAUTHORIZED {
                invalid_token()
            } else {
                e
            }
        })
}
async fn info(
    S(s): S<State>,
    Extension(mode): Extension<AppType>,
    h: HeaderMap,
) -> Result<Json<Value>> {
    Ok(Json(bearer_for(&s, &h, mode, true).await?.claims(&s.cfg)))
}
async fn picture(S(s): S<State>, Path(id): Path<Uuid>) -> Result<Response> {
    let a = access(&s, AppType::Authorized, None, Some(id), false).await?;
    a.require_scope("profile")?;
    let data = sqlx::query_scalar::<_, Vec<u8>>("SELECT image FROM avatars WHERE user_id=$1")
        .bind(a.me.id)
        .fetch_one(&s.pool)
        .await?;
    Ok(([("content-type", "image/webp")], data).into_response())
}

// Protected resource checks do not read the profile or cache membership decisions.
// The token, current session, user, grant and admission rule share a database snapshot.
#[derive(sqlx::FromRow)]
struct ActiveGrant {
    sid: String,
    reference: Uuid,
    subject: String,
    expires: DateTime<Utc>,
    policy: String,
    required: i64,
    matched: i64,
    scopes: Vec<String>,
}
async fn introspect(
    S(s): S<State>,
    Extension(mode): Extension<AppType>,
    h: HeaderMap,
    Form(f): Form<FormData>,
) -> Result<Json<Value>> {
    let (id, secret) = credentials(&s, &h, &f).await?;
    let inactive = || Ok(Json(json!({"active":false})));
    let digest = (f.token.len() == 43).then(|| hash(&f.token));
    // Fetch the client credential and candidate decision together. An absent
    // grant still permits authenticating the application before returning inactive.
    let row = sqlx::query(include_str!("sql/introspect.sql"))
        .bind(digest)
        .bind(&id)
        .bind(mode)
        .fetch_optional(&s.pool)
        .await?;
    let row = verify_client_row(&s, &h, row, &secret).await?;
    if f.token.is_empty() {
        return Err(bad("缺少令牌"));
    }
    if row.try_get::<Option<&str>, _>("sid")?.is_none() {
        return inactive();
    }
    let a = ActiveGrant::from_row(&row)?;
    if !s
        .redis
        .clone()
        .exists::<_, bool>(s.key("active", &a.sid))
        .await?
    {
        return inactive();
    }
    if mode == AppType::Authorized && !rules::admit(&a.policy, a.required, a.matched) {
        return inactive();
    }
    if mode == AppType::Internal && f.activity {
        s.touch(&a.sid).await?;
    }
    let mut result = json!({"active":true,"client_id":id,"sub":a.subject,"exp":a.expires.timestamp(),
        "iss":mode.issuer(&s.cfg),"scope":a.scopes.join(" "),"token_type":"Bearer"});
    if mode == AppType::Internal {
        result["sid"] = json!(a.reference);
        set_identity_claims(
            &mut result,
            row.try_get("groups")?,
            row.try_get("system_admin")?,
        );
    }
    Ok(Json(result))
}
async fn revoke(
    S(s): S<State>,
    Extension(mode): Extension<AppType>,
    h: HeaderMap,
    Form(f): Form<FormData>,
) -> Result<StatusCode> {
    let c = authenticate_for(&s, &h, &f, mode).await?;
    if f.token.is_empty() {
        return Err(bad("缺少待撤销的令牌"));
    }
    sqlx::query(
        "DELETE FROM access_tokens WHERE client_id=$1 AND (digest=$2 OR refresh_digest=$2)",
    )
    .bind(c.id)
    .bind(hash(&f.token))
    .execute(&s.pool)
    .await?;
    Ok(StatusCode::OK)
}

async fn profile(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let a = bearer(&s, &h).await?;
    a.require_scope("profile.write")?;
    if !flag(&v, "confirmed") {
        return Err(denied());
    }
    account::save_profile(&s, &a.me, &h, &v).await
}
async fn avatar(S(s): S<State>, h: HeaderMap, b: axum::body::Bytes) -> Result<Json<Value>> {
    let a = bearer(&s, &h).await?;
    a.require_scope("profile.write")?;
    if head(&h, "x-dn7-confirmed") != "1" {
        return Err(denied());
    }
    account::upload(&s, a.me.id, b.to_vec()).await
}
async fn contact(S(s): S<State>, h: HeaderMap, Path(uid): Path<i64>) -> Result<Json<Value>> {
    let a = bearer(&s, &h).await?;
    a.require_scope("contacts.read")?;
    let d=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',u.id,'picture',u.avatar,'nickname',u.nickname)
      FROM grants g JOIN users u ON u.id=g.user_id WHERE u.id=$1 AND g.client_id=$2 AND g.revoked_at IS NULL AND u.removed_at IS NULL AND u.deleting_at IS NULL")
     .bind(uid).bind(a.client.id).fetch_one(&s.pool).await?;
    Ok(Json(d))
}
// An offline check needs the application's own grant, never a live session.
async fn app_access(S(s): S<State>, h: HeaderMap, Path(uid): Path<i64>) -> Result<Json<Value>> {
    let (id, secret) = credentials(&s, &h, &FormData::default()).await?;
    let row = sqlx::query(
        "SELECT c.secret_hash,c.previous_hash,c.previous_until,EXISTS(
             SELECT FROM grants g JOIN users u ON u.id=g.user_id
             WHERE g.client_id=c.id AND g.user_id=$2 AND g.revoked_at IS NULL
               AND u.removed_at IS NULL AND u.deleting_at IS NULL
               AND (u.banned_until IS NULL OR u.banned_until<=now())
         ) AS allowed FROM clients c
         WHERE c.id=$1 AND c.enabled AND c.login_enabled AND c.app_type='internal' AND c.debug_parent IS NULL",
    )
    .bind(id)
    .bind(uid)
    .fetch_optional(&s.pool)
    .await?;
    let row = verify_client_row(&s, &h, row, &secret).await?;
    let allowed: bool = row.try_get("allowed")?;
    Ok(Json(json!({"allowed":allowed})))
}

// Compare the configuration of this credential only. No requests to supplied
// URLs, browser transactions, grant checks, or parent configuration disclosure.
async fn app_preflight(
    S(s): S<State>,
    h: HeaderMap,
    axum::extract::RawForm(body): axum::extract::RawForm,
) -> Result<Json<Value>> {
    let (id, secret) = credentials(&s, &h, &FormData::default()).await?;
    let p = Parameters::parse(&body)?;
    if p.duplicate
        || !matches!(p.get("environment"), "production" | "debug")
        || p.get("redirect_uri").is_empty()
        || p.pairs.iter().any(|(k, v)| {
            v.len() > 2048
                || !matches!(
                    k.as_str(),
                    "environment"
                        | "redirect_uri"
                        | "post_logout_redirect_uri"
                        | "webhook"
                        | "backchannel_logout_uri"
                )
        })
    {
        return Err(bad("请检查应用预检参数"));
    }
    // One snapshot binds the match flags to the verified, live credential.
    let row=sqlx::query(
        "SELECT secret_hash,previous_hash,previous_until,
           (debug_parent IS NOT NULL)=($2='debug') AS environment_matches,
           $3=ANY(callbacks) AS redirect_uri_matches,
           CASE WHEN $4='' THEN cardinality(logout_callbacks)=0 ELSE $4=ANY(logout_callbacks) END AS post_logout_redirect_uri_matches,
           coalesce(webhook,'')=$5 AS webhook_matches,
           coalesce(backchannel_logout_uri,'')=$6 AS backchannel_logout_uri_matches
         FROM live_clients WHERE id=$1 AND app_type='internal'"
    ).bind(&id).bind(p.get("environment")).bind(p.get("redirect_uri")).bind(p.get("post_logout_redirect_uri"))
      .bind(p.get("webhook")).bind(p.get("backchannel_logout_uri")).fetch_optional(&s.pool).await?;
    let row = verify_client_row(&s, &h, row, &secret).await?;
    s.rate("app-preflight", &id, 60, 60).await?;
    let mut result = json!({});
    for name in [
        "environment",
        "redirect_uri",
        "post_logout_redirect_uri",
        "webhook",
        "backchannel_logout_uri",
    ] {
        if p.has(name) {
            let flag = format!("{name}_matches");
            let value: bool = row.try_get(flag.as_str())?;
            result[flag] = json!(value);
        }
    }
    Ok(Json(result))
}

// The directory is application metadata, independent of any user's grants.
async fn app_groups(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let (id, secret) = service_credentials(&s, &h).await?;
    let row=sqlx::query("SELECT secret_hash,previous_hash,previous_until FROM clients WHERE id=$1 AND enabled AND app_type='internal' AND debug_parent IS NULL AND NOT builtin").bind(&id).fetch_optional(&s.pool).await?;
    verify_client_row(&s, &h, row, &secret).await?;
    let items = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',id,'name',name) FROM roles ORDER BY builtin DESC,(name='系统管理员') DESC,id",
    )
    .fetch_all(&s.pool)
    .await?;
    Ok(Json(json!({"items":items})))
}
// A service can still owe an account cleanup after disabling browser login.
// This check is limited to the formal internal event consumer.
async fn event_recipient(s: &State, h: &HeaderMap, f: &FormData) -> Result<String> {
    let (id, secret) = credentials(s, h, f).await?;
    let row = sqlx::query(
        "SELECT secret_hash,previous_hash,previous_until FROM clients WHERE id=$1 AND enabled
        AND app_type='internal' AND debug_parent IS NULL AND NOT builtin",
    )
    .bind(&id)
    .fetch_optional(&s.pool)
    .await?;
    verify_client_row(s, h, row, &secret).await?;
    Ok(id)
}
async fn events(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let recipient = event_recipient(&s, &h, &FormData::default()).await?;
    let items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'type',kind,'user_id',user_id,'at',created_at,'data',payload::jsonb)
        FROM outbox o WHERE client_id=$1 AND kind<>'oidc.logout' AND state IN ('waiting','failed')
        AND (kind<>'groups.changed' OR EXISTS(SELECT FROM grants g WHERE g.client_id=o.client_id
             AND g.user_id=o.user_id AND g.revoked_at IS NULL AND g.since<=o.created_at))
        ORDER BY created_at,id LIMIT 100")
        .bind(&recipient).fetch_all(&s.pool).await?;
    Ok(Json(json!({"items":items})))
}
async fn ack(S(s): S<State>, h: HeaderMap, Form(f): Form<FormData>) -> Result<Json<Value>> {
    let recipient = event_recipient(&s, &h, &f).await?;
    let event = Uuid::parse_str(&f.event_id).map_err(|_| bad("无效的事件 ID"))?;
    let cleanup=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM outbox WHERE client_id=$1 AND id=$2 AND kind='account.removed')")
        .bind(&recipient).bind(event).fetch_one(&s.pool).await?;
    if cleanup {
        if !jobs::valid_cleanup(&f.result) {
            return Err(bad("请报告本应用对注销账号的实际处理结果"));
        }
        sqlx::query("WITH report AS(UPDATE outbox SET state=CASE WHEN $3='failed' THEN 'failed' ELSE 'sent' END,
            cleanup_result=$3,finished_at=now() WHERE id=$1 AND client_id=$2 AND kind='account.removed' AND state<>'sent'
            AND cleanup_result IS DISTINCT FROM $3 RETURNING user_id,client_id,cleanup_result,id)
            INSERT INTO audit(user_id,action,target,detail) SELECT user_id,'account.cleanup_report',client_id,
            jsonb_build_object('result',cleanup_result,'id',id) FROM report")
          .bind(event).bind(&recipient).bind(&f.result).execute(&s.pool).await?;
    } else {
        sqlx::query("UPDATE outbox SET state='sent',finished_at=now() WHERE client_id=$1 AND id=$2 AND kind<>'account.removed' AND kind<>'oidc.logout' AND state IN ('waiting','failed')")
          .bind(&recipient).bind(event).execute(&s.pool).await?;
    }
    Ok(ok())
}

// A link can only be minted with a live app grant. Completing a password
// change ends that login, so only the return operation uses the old cookie hash.
async fn account_link(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let a = bearer(&s, &h).await?;
    let section = required(&v, "section", 32)?;
    if !matches!(
        section,
        "overview" | "profile" | "security" | "devices" | "grants" | "history" | "delete"
    ) {
        return Err(bad("无效的账号中心页面"));
    }
    let uri = required(&v, "return_uri", 2048)?;
    let state = required(&v, "state", 1024)?;
    if !a.client.callbacks.iter().any(|c| c == uri) && a.client.home != uri {
        return Err(bad("返回地址未登记"));
    }
    let key=s.ticket("return",&json!({"app":a.client.id,"version":a.client.version,"sid":a.me.sid,"uri":uri,"state":state}),1800).await?;
    Ok(Json(
        json!({"url":format!("{}/account/{section}?from={key}",s.cfg.issuer)}),
    ))
}
async fn account_return(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let ticket = required(&v, "ticket", 64)?;
    let data = s
        .lookup("return", ticket, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    let sid = session::cookie(&s, &h, "session")
        .map(hash)
        .ok_or_else(invalid_ticket)?;
    if !equal(field(&data, "sid"), &sid) {
        return Err(invalid_ticket());
    }
    let client = s.client(field(&data, "app")).await?;
    let uri = field(&data, "uri");
    if client.app_type != AppType::Internal
        || client.debug_parent.is_some()
        || !client.enabled
        || client.version != data["version"].as_i64().unwrap_or(-1)
        || !client.callbacks.iter().any(|p| p == uri) && uri != client.home
    {
        return Err(invalid_ticket());
    }
    let mut uri = Url::parse(uri).map_err(|_| invalid_ticket())?;
    let outcome = if flag(&v, "cancel") {
        "cancelled"
    } else {
        "done"
    };
    uri.query_pairs_mut()
        .append_pair("state", field(&data, "state"))
        .append_pair("dn7_result", outcome);
    s.take("return", ticket).await?;
    Ok(Json(json!({"url":uri.as_str()})))
}
// A guest page can watch for a change without receiving any user identifiers.
// No third-party cookie, cross-domain bearer token or background identity grant.
async fn watch(S(s): S<State>, h: HeaderMap, Form(f): Form<FormData>) -> Result<Json<Value>> {
    let c = authenticate(&s, &h, &f).await?;
    let browser = if f.watch.len() == 43 {
        // Drain legacy server-side tickets for their remaining TTL only.
        let ticket = s
            .lookup("watch", &f.watch, false)
            .await?
            .ok_or_else(invalid_ticket)?;
        if field(&ticket, "app") != c.id {
            return Err(invalid_ticket());
        }
        field(&ticket, "browser").to_string()
    } else {
        if f.watch.len() > 180 {
            return Err(invalid_ticket());
        }
        let raw = s
            .open(&format!("watch:v1:{}", c.id), &f.watch)
            .map_err(|_| invalid_ticket())?;
        let (browser, created): (String, i64) =
            serde_json::from_slice(&raw).map_err(|_| invalid_ticket())?;
        if !fresh_watch(created, Utc::now().timestamp()) {
            return Err(invalid_ticket());
        }
        browser
    };
    let changed = s.lookup("browser-login", &browser, false).await?.is_some();
    Ok(Json(json!({"changed":changed})))
}
pub fn routes() -> Router<State> {
    let standard = Router::new()
        .route(
            "/authorize",
            get(authorization::begin).post(authorization::begin),
        )
        .route("/resume", get(authorization::resume))
        .route("/jwks", get(jwks))
        .route("/token", post(tokens::token))
        .route("/userinfo", get(info).post(info))
        .route("/introspect", post(introspect))
        .route("/revoke", post(revoke));
    let authorized = standard
        .clone()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/picture/{id}", get(picture))
        .layer(Extension(AppType::Authorized));
    let internal = Router::new()
        .merge(authorization::browser::routes())
        .nest("/oauth", standard)
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/api/v1/authorize", post(authorization::authorize))
        .route("/oauth/watch", post(watch))
        .route("/api/v1/app/account-link", post(account_link))
        .route("/api/v1/account/return", post(account_return))
        .route("/oauth/events", get(events).post(ack))
        .route("/api/v1/app/logout", post(logout::request))
        .route("/logout", get(logout::start).post(logout::start))
        .route("/api/v1/logout/confirm", post(logout::confirm))
        .route("/api/v1/app/profile", post(profile))
        .route(
            "/api/v1/app/avatar",
            post(avatar).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/api/v1/app/preflight", post(app_preflight))
        .route("/api/v1/app/groups", get(app_groups))
        .route("/api/v1/app/users/{id}", get(contact))
        .route("/api/v1/app/users/{id}/access", get(app_access))
        .layer(Extension(AppType::Internal));
    internal
        .nest("/oidc", authorized)
        .route("/api/v1/mock", get(mock::sample))
}
