//! The source owns the login, the audience owns its cookie. ID only
//! attests the user/source relationship and never decides resource access.
use super::*;
use serde::Serialize;

mod account;
#[derive(FromRow)]
pub(super) struct Live {
    pub caller_id: String,
    source_id: String,
    source_name: String,
    pub target_id: String,
    target_name: String,
    recipient_id: String,
    family: Uuid,
    pub user_id: i64,
    sid: Uuid,
    session_key: String,
    expires_at: DateTime<Utc>,
    pub debug: bool,
    pub verify_url: String,
    callbacks: Vec<String>,
    manual_origins: Vec<String>,
    min_protocol_version: i32,
    protocol_version: i32,
    epochs: Vec<i64>,
    pub session_id: String,
    pub generation: i64,
    link_version: i64,
    blocked: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    source: String,
    target: String,
    recipient: String,
    sid: Uuid,
    user: i64,
    family: Uuid,
    origin: String,
    version: i32,
    challenge: String,
    epochs: Vec<i64>,
    link_version: i64,
}
const LIVE: &str = include_str!("../sql/delegation.sql");
const CODE: &str = "delegation-code";
const CONFIRM: &str = "delegation-confirm";
fn revoked() -> Error {
    Error(
        StatusCode::FORBIDDEN,
        "delegation_revoked",
        "此委托已撤销，请本人重新授权",
    )
}
fn expired() -> Error {
    Error(
        StatusCode::FORBIDDEN,
        "delegation_expired",
        "来源登录已失效，请重新登录",
    )
}
fn incompatible() -> Error {
    Error(
        StatusCode::CONFLICT,
        "protocol_incompatible",
        "协议版本不兼容",
    )
}
fn inactive() -> Json<Value> {
    Json(json!({"active":false}))
}

impl Live {
    fn accepts(&self, origin: &str, version: i32) -> Result<()> {
        if !directory::accepts(origin, &self.callbacks, &self.manual_origins, self.debug) {
            return Err(denied());
        }
        if !(self.min_protocol_version..=self.protocol_version).contains(&version) {
            return Err(incompatible());
        }
        Ok(())
    }
    fn recipient(&self, caller: &Principal) -> bool {
        caller.id == self.recipient_id
            && self.epochs[2] == caller.epoch
            && self.epochs[3] == caller.credential_epoch
    }
    fn response(&self, id: Uuid, origin: &str, version: i32) -> Json<Value> {
        Json(
            json!({"active":true,"delegation_id":id,"user_id":self.user_id,"application_id":self.source_id,
        "target_id":self.target_id,"origin":origin,"environment":environment(self.debug),
        "expires_at":self.expires_at,"protocol_version":version}),
        )
    }
    async fn active(&self, s: &State) -> Result<bool> {
        Ok(s.redis
            .clone()
            .exists::<_, bool>(s.key("active", &self.session_key))
            .await?)
    }
    async fn verify(&self, s: &State) -> Result<bool> {
        if !self.active(s).await? {
            return Ok(false);
        }
        // Never hold a transaction or pool connection across the network.
        if !source::verify(s, self).await? {
            end_source(s, &self.caller_id, &self.session_id, self.generation).await?;
            return Ok(false);
        }
        Ok(self.expires_at > Utc::now() && (self.verify_url.is_empty() || self.active(s).await?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    access_token: String,
    target_id: String,
    origin: String,
    source_session_id: String,
    session_version: i64,
    code_challenge: String,
    protocol_version: i32,
}
fn opaque_field(v: &str, range: std::ops::RangeInclusive<usize>) -> bool {
    range.contains(&v.len())
        && v.bytes()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_'))
}
async fn start(s: State, h: HeaderMap, q: Start, consent: bool) -> Result<Json<Value>> {
    let caller = caller(&s, &h).await?;
    if !opaque_field(&q.source_session_id, 16..=128)
        || q.session_version < 1
        || !opaque_field(&q.code_challenge, 43..=43)
        || q.access_token.len() > 128
        || q.target_id.len() > 128
        || q.origin.len() > 512
    {
        return Err(bad("请检查来源登录及浏览器凭据"));
    }
    s.rate("delegation-start", &caller.id, 600, 60).await?;
    let mut info = sqlx::query_as::<_, Live>(&format!("{LIVE} AND c.digest=$1 AND c.client_id=$3"))
        .bind(hash(&q.access_token))
        .bind(&q.target_id)
        .bind(&caller.id)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(expired)?;
    if caller.epoch != info.epochs[0] || caller.credential_epoch != info.epochs[1] {
        return Err(denied());
    }
    if !info.active(&s).await? {
        return Err(expired());
    }
    info.accepts(&q.origin, q.protocol_version)?;
    if info.blocked != consent {
        return Err(if info.blocked {
            revoked()
        } else {
            conflict("当前委托无需重新授权")
        });
    }
    if info.generation == 0 {
        sqlx::query("INSERT INTO delegation_sources(family,client_id,session_id,generation) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(info.family).bind(&caller.id).bind(&q.source_session_id).bind(q.session_version).execute(&s.pool).await?;
        let matches:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM delegation_sources WHERE family=$1 AND session_id=$2 AND generation=$3 AND ended_at IS NULL)")
            .bind(info.family).bind(&q.source_session_id).bind(q.session_version).fetch_one(&s.pool).await?;
        if !matches {
            return Err(expired());
        }
        info.session_id = q.source_session_id.clone();
        info.generation = q.session_version;
    }
    if info.session_id != q.source_session_id || info.generation != q.session_version {
        return Err(expired());
    }
    let permit = Permit {
        source: info.source_id,
        target: info.target_id,
        recipient: info.recipient_id,
        sid: info.sid,
        user: info.user_id,
        family: info.family,
        origin: q.origin,
        version: q.protocol_version,
        challenge: q.code_challenge,
        epochs: info.epochs,
        link_version: info.link_version,
    };
    if consent {
        let request = s.ticket(CONFIRM, &json!(permit), 300).await?;
        Ok(Json(
            json!({"url":format!("{}/delegate?request={request}",s.cfg.issuer),"expires_in":300}),
        ))
    } else {
        let code = s.ticket(CODE, &json!(permit), 60).await?;
        Ok(Json(json!({"code":code,"expires_in":60})))
    }
}
async fn create(S(s): S<State>, h: HeaderMap, Json(q): Json<Start>) -> Result<Json<Value>> {
    start(s, h, q, false).await
}
async fn authorize(S(s): S<State>, h: HeaderMap, Json(q): Json<Start>) -> Result<Json<Value>> {
    start(s, h, q, true).await
}

async fn read(s: &State, kind: &str, token: &str) -> Result<Permit> {
    if !opaque_field(token, 43..=43) {
        return Err(invalid_ticket());
    }
    let data = s
        .lookup(kind, token, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    serde_json::from_value(data).map_err(|_| invalid_ticket())
}
impl Permit {
    async fn live(&self, s: &State, blocked: bool) -> Result<Live> {
        let row =
            sqlx::query_as::<_, Live>(&format!("{LIVE} AND c.family=$1 AND ds.family IS NOT NULL"))
                .bind(self.family)
                .bind(&self.target)
                .fetch_optional(&s.pool)
                .await?
                .ok_or_else(expired)?;
        if row.user_id != self.user
            || row.source_id != self.source
            || row.recipient_id != self.recipient
            || row.sid != self.sid
            || row.epochs != self.epochs
            || row.link_version != self.link_version
            || row.blocked != blocked
        {
            return Err(if row.blocked { revoked() } else { expired() });
        }
        row.accepts(&self.origin, self.version)?;
        Ok(row)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Swap {
    code: String,
    application_id: String,
    origin: String,
    code_verifier: String,
}
async fn exchange(S(s): S<State>, h: HeaderMap, Json(q): Json<Swap>) -> Result<Json<Value>> {
    let dest = caller(&s, &h).await?;
    let permit = read(&s, CODE, &q.code).await?;
    if permit.recipient != dest.id
        || permit.origin != q.origin
        || permit.source != q.application_id
        || !opaque_field(&q.code_verifier, 43..=128)
        || !equal(&permit.challenge, &hash(&q.code_verifier))
    {
        return Err(denied());
    }
    let info = permit.live(&s, false).await?;
    if !info.recipient(&dest) || !info.verify(&s).await? {
        return Err(expired());
    }
    s.take(CODE, &q.code).await?;
    let mut tx = s.pool.begin().await?;
    // Recheck generation, login and both credential epochs after the callback.
    // A revocation that wins the row lock cannot be undone by this grant.
    let fresh = sqlx::query_as::<_, Live>(&format!(
        "{LIVE} AND c.family=$1 AND ds.family IS NOT NULL FOR SHARE OF c,p,t,d"
    ))
    .bind(info.family)
    .bind(&info.target_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(expired)?;
    if fresh.epochs != info.epochs
        || fresh.link_version != info.link_version
        || fresh.blocked
        || fresh.recipient_id != dest.id
    {
        return Err(expired());
    }
    let exists = sqlx::query_scalar::<_, Uuid>(
        "SELECT family FROM delegation_sources WHERE family=$1 AND ended_at IS NULL FOR SHARE",
    )
    .bind(info.family)
    .fetch_optional(&mut *tx)
    .await?;
    if exists.is_none() {
        return Err(expired());
    }
    let link = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO delegation_links(user_id,source_id,target_id,debug,established_at)
      VALUES($1,$2,$3,$4,now()) ON CONFLICT(user_id,source_id,target_id,debug) DO UPDATE SET
      established_at=coalesce(delegation_links.established_at,now())
      WHERE NOT delegation_links.blocked AND delegation_links.generation=$5 RETURNING id",
    )
    .bind(info.user_id)
    .bind(&info.source_id)
    .bind(&info.target_id)
    .bind(info.debug)
    .bind(info.link_version)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(revoked)?;
    // Replace only the same browser binding, never another source.
    sqlx::query("DELETE FROM delegations WHERE family=$1 AND link=$2 AND origin=$3")
        .bind(info.family)
        .bind(link)
        .bind(&q.origin)
        .execute(&mut *tx)
        .await?;
    let id:Uuid=sqlx::query_scalar("INSERT INTO delegations(link,family,source_id,target_id,debug,origin,protocol_version,epochs,generation)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id")
        .bind(link).bind(info.family).bind(&info.source_id).bind(&info.target_id).bind(info.debug)
        .bind(&q.origin).bind(permit.version).bind(&info.epochs).bind(info.link_version).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(fresh.response(id, &q.origin, permit.version))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspect {
    delegation_id: Uuid,
    application_id: String,
    origin: String,
}
async fn inspect(s: &State, dest: &Principal, q: &Inspect) -> Result<Option<(Live, i32)>> {
    let sql = format!(
        "SELECT a.*,b.protocol_version AS used_version FROM ({LIVE}
        AND p.id=$3 AND d.id=$4 AND NOT l.blocked AND ds.family IS NOT NULL
        AND c.family=(SELECT family FROM delegations WHERE id=$1)) a
        JOIN delegations b ON b.id=$1 AND b.link=a.link_id AND b.family=a.family AND b.origin=$5
        AND b.epochs=a.epochs AND b.generation=a.link_version
        AND b.protocol_version BETWEEN a.min_protocol_version AND a.protocol_version"
    );
    #[derive(FromRow)]
    struct Checked {
        used_version: i32,
        #[sqlx(flatten)]
        info: Live,
    }
    let Some(Checked { info, used_version }) = sqlx::query_as::<_, Checked>(&sql)
        .bind(q.delegation_id)
        .bind(&dest.application_id)
        .bind(&q.application_id)
        .bind(&dest.id)
        .bind(&q.origin)
        .fetch_optional(&s.pool)
        .await?
    else {
        return Ok(None);
    };
    if !info.recipient(dest) || info.accepts(&q.origin, used_version).is_err() {
        return Ok(None);
    }
    Ok(Some((info, used_version)))
}
async fn introspect(S(s): S<State>, h: HeaderMap, Json(q): Json<Inspect>) -> Result<Json<Value>> {
    let caller = caller(&s, &h).await?;
    let Some((info, version)) = inspect(&s, &caller, &q).await? else {
        return Ok(inactive());
    };
    if !info.verify(&s).await? {
        return Ok(inactive());
    }
    if !info.verify_url.is_empty() && inspect(&s, &caller, &q).await?.is_none() {
        return Ok(inactive());
    }
    Ok(info.response(q.delegation_id, &q.origin, version))
}
async fn revoke(S(s): S<State>, h: HeaderMap, Json(q): Json<Inspect>) -> Result<Json<Value>> {
    let d = caller(&s, &h).await?;
    sqlx::query("DELETE FROM delegations WHERE id=$1 AND target_id=$2 AND debug=$3 AND source_id=$4 AND origin=$5")
        .bind(q.delegation_id).bind(d.application_id).bind(d.debug).bind(q.application_id).bind(q.origin)
        .execute(&s.pool).await?;
    Ok(ok())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct End {
    source_session_id: String,
    session_version: i64,
}
async fn end_source(s: &State, caller: &str, session: &str, version: i64) -> Result<()> {
    let mut tx = s.pool.begin().await?;
    if let Some(family)=sqlx::query_scalar::<_,Uuid>("UPDATE delegation_sources SET ended_at=now()
       WHERE client_id=$1 AND session_id=$2 AND generation=$3 AND ended_at IS NULL RETURNING family")
        .bind(caller).bind(session).bind(version).fetch_optional(&mut *tx).await?{
        sqlx::query("DELETE FROM delegations WHERE family=$1").bind(family).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
async fn end(S(s): S<State>, h: HeaderMap, Json(q): Json<End>) -> Result<Json<Value>> {
    let src = caller(&s, &h).await?;
    end_source(&s, &src.id, &q.source_session_id, q.session_version).await?;
    Ok(ok())
}
pub(super) fn routes() -> Router<State> {
    Router::new()
        .route("/app/delegations/create", post(create))
        .route("/app/delegations/exchange", post(exchange))
        .route("/app/delegations/introspect", post(introspect))
        .route("/app/delegations/revoke", post(revoke))
        .route("/app/delegations/revoke-session", post(end))
        .route("/app/delegations/authorize", post(authorize))
        .route("/account/delegations", get(account::list))
        .route("/account/delegations/revoke", post(account::block))
        .route(
            "/account/delegations/confirmation",
            get(account::preview).post(account::confirm),
        )
}
