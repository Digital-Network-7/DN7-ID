use super::*;
use axum::response::{IntoResponse, Response};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestForm {
    grant_type: String,
    resource: String,
    protocol_version: i32,
    instance_id: Option<Uuid>,
    #[serde(default)]
    instance_name: String,
}
#[derive(FromRow)]
pub(super) struct Pair {
    src_id: String,
    application_id: String,
    src_version: i64,
    src_credential: i64,
    target_version: i64,
    target_credential: i64,
    target_id: String,
    min_protocol_version: i32,
    protocol_version: i32,
    deadline: Option<DateTime<Utc>>,
}

// Lock the physical credentials and parents only for issuance, never for
// ordinary status checks. The target ID is taken from the requested resource.
const PAIR:&str="SELECT c.id src_id,p.id application_id,p.security_version src_version,c.security_version src_credential,
    t.security_version target_version,d.security_version target_credential,d.id target_id,
    t.min_protocol_version,t.protocol_version,least(c.debug_until,d.debug_until) deadline
    FROM clients c JOIN clients p ON p.id=coalesce(c.debug_parent,c.id)
      JOIN clients t ON t.id=$2 AND t.debug_parent IS NULL
      JOIN clients d ON CASE WHEN $3 THEN d.debug_parent=t.id ELSE d.id=t.id END
    WHERE c.id=$1 AND (c.debug_parent IS NOT NULL)=$3 AND p.app_type='internal' AND t.app_type='internal'
      AND p.enabled AND c.enabled AND t.enabled AND d.enabled AND p.can_call AND t.can_provide
      AND (NOT $3 OR (t.debug_api_url<>'' AND c.debug_until>now() AND d.debug_until>now()))";

fn unsupported(pair: &Pair) -> Response {
    (
        StatusCode::CONFLICT,
        Json(
            json!({"error":"protocol_incompatible","message":"协议版本不兼容",
        "min_protocol_version":pair.min_protocol_version,"protocol_version":pair.protocol_version}),
        ),
    )
        .into_response()
}

pub(super) async fn issue(
    S(s): S<State>,
    h: HeaderMap,
    Form(f): Form<RequestForm>,
) -> Result<Response> {
    let c = caller(&s, &h).await?;
    if f.grant_type != "client_credentials" {
        return Err(Error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "不支持该授权方式",
        ));
    }
    if f.instance_name.chars().count() > 64 || f.instance_name.chars().any(char::is_control) {
        return Err(bad("请检查实例名称"));
    }
    let target = f
        .resource
        .strip_prefix(&resource("", c.debug))
        .filter(|v| !v.is_empty() && v.len() <= 96)
        .ok_or_else(denied)?;
    s.rate("service-issue", &c.id, 120, 60).await?;
    let thumb = proof::accept(&s, &h, "token").await?;
    let grant = grant(
        &s,
        Identity::App(&c),
        target,
        f.protocol_version,
        f.instance_id,
        &f.instance_name,
        &thumb,
    )
    .await?;
    Ok(match grant {
        Ok(data) => Json(data).into_response(),
        Err(pair) => unsupported(&pair),
    })
}

pub(super) enum Identity<'a> {
    App(&'a Principal),
    Managed(i64),
}

pub(super) async fn grant(
    s: &State,
    client: Identity<'_>,
    target: &str,
    protocol: i32,
    instance: Option<Uuid>,
    label: &str,
    jkt: &str,
) -> Result<std::result::Result<Value, Pair>> {
    let (source, debug, epoch, credential_epoch) = match client {
        Identity::App(c) => (c.id.as_str(), c.debug, c.epoch, c.credential_epoch),
        Identity::Managed(epoch) => ("dn7_identity", false, epoch, epoch),
    };
    let mut tx = s.pool.begin().await?;
    let pair = sqlx::query_as::<_, Pair>(&format!("{PAIR} FOR SHARE OF p,c,t,d"))
        .bind(source)
        .bind(target)
        .bind(debug)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;
    if epoch != pair.src_version || credential_epoch != pair.src_credential {
        return Err(denied());
    }
    if !(pair.min_protocol_version..=pair.protocol_version).contains(&protocol) {
        return Ok(Err(pair));
    }
    let id = instances::bind(&mut tx, source, jkt, label, instance).await?;
    let now = Utc::now().timestamp();
    let exp = pair
        .deadline
        .map_or(now + 86400, |t| t.timestamp().min(now + 86400));
    if exp <= now {
        return Err(denied());
    }
    let jti = Uuid::new_v4();
    let claims = json!({"iss":s.cfg.issuer,"sub":pair.application_id,"application_id":pair.application_id,
      "client_id":pair.src_id,"aud":resource(target,debug),"iat":now,"exp":exp,"jti":jti,
      "environment":environment(debug),"instance_id":id,"cnf":{"jkt":jkt},"protocol_version":protocol,
      "security_version":pair.src_version,"target_security_version":pair.target_version,
      "credential_version":pair.src_credential,"target_credential_version":pair.target_credential,
      "target_client_id":pair.target_id});
    sqlx::query("INSERT INTO audit(action,target,detail) VALUES('application.token',$1,$2)")
        .bind(source)
        .bind(
            json!({"target_id":target,"instance_id":id,"jti":jti,"environment":environment(debug)}),
        )
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let token = oidc::sign_service(&s.cfg, claims, "at+jwt").await?;
    Ok(Ok(
        json!({"token_type":"DPoP","access_token":token,"expires_in":exp-now,"instance_id":id,
        "resource":resource(target,debug),"renew_after":(exp-now-3600).max(0)}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TokenQuery {
    token: String,
}
fn claims(s: &State, token: &str, audience: &str) -> Option<Value> {
    if token.len() > 16384 {
        return None;
    }
    let h = decode_header(token).ok()?;
    if h.alg != Algorithm::RS256 || h.typ.as_deref() != Some("at+jwt") {
        return None;
    }
    let kid = h.kid?;
    let jwk = s
        .cfg
        .public_keys()
        .into_iter()
        .find(|key| key["kid"] == kid)?;
    let public = DecodingKey::from_rsa_components(field(&jwk, "n"), field(&jwk, "e")).ok()?;
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 0;
    v.set_issuer(&[&s.cfg.issuer]);
    v.set_audience(&[audience]);
    v.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    let value = decode::<Value>(token, &public, &v).ok()?.claims;
    let now = Utc::now().timestamp();
    let iat = value["iat"].as_i64()?;
    let exp = value["exp"].as_i64()?;
    if iat > now + 30
        || exp <= now
        || exp <= iat
        || exp.saturating_sub(iat) > 86400
        || value["aud"] != audience
    {
        return None;
    }
    Some(value)
}

pub(super) async fn introspect(
    S(s): S<State>,
    h: HeaderMap,
    Form(f): Form<TokenQuery>,
) -> Result<Json<Value>> {
    let target = caller(&s, &h).await?;
    let inactive = || Ok(Json(json!({"active":false})));
    let Some(mut v) = claims(
        &s,
        &f.token,
        &resource(&target.application_id, target.debug),
    ) else {
        return inactive();
    };
    if v["target_client_id"] != target.id || v["environment"] != environment(target.debug) {
        return inactive();
    }
    let Ok(instance) = Uuid::parse_str(field(&v, "instance_id")) else {
        return inactive();
    };
    let sql = format!(
        "{PAIR} AND EXISTS(SELECT FROM application_instances i WHERE i.client_id=c.id AND i.id=$4 AND i.jkt=$5 AND i.revoked_at IS NULL)"
    );
    let pair = sqlx::query_as::<_, Pair>(&sql)
        .bind(field(&v, "client_id"))
        .bind(&target.application_id)
        .bind(target.debug)
        .bind(instance)
        .bind(field(&v["cnf"], "jkt"))
        .fetch_optional(&s.pool)
        .await?;
    let Some(p) = pair else { return inactive() };
    if v["security_version"] != p.src_version
        || v["target_security_version"] != p.target_version
        || v["credential_version"] != p.src_credential
        || v["target_credential_version"] != p.target_credential
        || v["sub"] != p.application_id
        || v["application_id"] != p.application_id
        || !v["protocol_version"].as_i64().is_some_and(|x| {
            (i64::from(p.min_protocol_version)..=i64::from(p.protocol_version)).contains(&x)
        })
    {
        return inactive();
    }
    v["active"] = json!(true);
    Ok(Json(v))
}
