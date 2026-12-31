//! First-party abuse controls. Browser tokens identify a storage context, never a person.
use crate::*;
use axum::{
    extract::{Query, State as S},
    routing::post,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
mod challenge;
pub(crate) mod registration;
pub(crate) mod verify;
pub(crate) use verify::{check, require_challenge};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    limit: i64,
    days: i64,
    click: i64,
    puzzle: i64,
    block: i64,
    retries: i64,
    methods: Vec<String>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            limit: 3,
            days: 30,
            click: 12,
            puzzle: 24,
            block: 60,
            retries: 3,
            methods: vec!["slide".into(), "rotate".into(), "pick".into()],
        }
    }
}
impl Policy {
    fn valid(&self) -> bool {
        (2..=10).contains(&self.limit)
            && (1..=90).contains(&self.days)
            && (1..=200).contains(&self.click)
            && self.click < self.puzzle
            && self.puzzle < self.block
            && self.block <= 500
            && (2..=8).contains(&self.retries)
            && (1..=3).contains(&self.methods.len())
            && self.methods.iter().enumerate().all(|(i, m)| {
                matches!(m.as_str(), "slide" | "rotate" | "pick") && !self.methods[..i].contains(m)
            })
    }
}
async fn policy(s: &State) -> Result<Policy> {
    let data: Value = sqlx::query_scalar("SELECT risk FROM platform")
        .fetch_one(&s.pool)
        .await?;
    Ok(serde_json::from_value(data)?)
}

pub(crate) fn tag(s: &State, domain: &str, text: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&s.cfg.key).expect("fixed key");
    mac.update(b"dn7-protection-v1\0");
    mac.update(domain.as_bytes());
    mac.update(&[0]);
    mac.update(text.as_bytes());
    crypto::enc(mac.finalize().into_bytes())
}
pub(crate) fn token(s: &State) -> String {
    let raw = opaque();
    format!("{}{}", raw, tag(s, "cookie", &raw))
}
fn read_token<'a>(s: &State, h: &'a HeaderMap) -> Option<&'a str> {
    let key = session::cookie(s, h, "device")?;
    if key.len() != 86 || !equal(&tag(s, "cookie", &key[..43]), &key[43..]) {
        return None;
    }
    Some(key)
}
pub(crate) fn device(s: &State, h: &HeaderMap) -> Option<String> {
    read_token(s, h).map(|t| tag(s, "device", t))
}
fn platform(h: &HeaderMap) -> String {
    let (device, os, browser) = session::device_info(h);
    format!("{device} · {os} · {browser}")
}
fn cohort(s: &State, h: &HeaderMap) -> String {
    tag(s, "cohort", &format!("{}|{}", network(h), platform(h)))
}
pub(crate) fn binding(s: &State, h: &HeaderMap) -> Result<String> {
    let dev = device(s, h).ok_or_else(needed)?;
    Ok(bind(s, h, &dev))
}
pub(crate) fn bind(s: &State, h: &HeaderMap, dev: &str) -> String {
    if let Some(flow) = h.get("x-dn7-direct") {
        return tag(
            s,
            "custom-browser",
            &format!(
                "{dev}|{}|{}|{}",
                ip(h),
                flow.to_str().unwrap_or_default(),
                head(h, "user-agent")
            ),
        );
    }
    tag(
        s,
        "browser",
        &format!("{dev}|{}|{}", ip(h), head(h, "user-agent")),
    )
}
fn needed() -> Error {
    Error(
        StatusCode::BAD_REQUEST,
        "human_required",
        "请重新完成安全验证",
    )
}
fn blocked(action: &str) -> Error {
    Error(
        StatusCode::TOO_MANY_REQUESTS,
        "environment",
        if action == "register" {
            "当前环境存在异常，暂时无法完成注册，请稍后再试。"
        } else {
            "当前环境存在异常，请稍后再试。"
        },
    )
}
async fn event(
    s: &State,
    h: &HeaderMap,
    dev: &str,
    action: &str,
    reason: &str,
    result: &str,
    seconds: Option<i64>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO risk_events(action,device,platform,reason,result,until_at)
        VALUES($1,$2,$3,$4,$5,now()+$6::bigint*interval '1 second')",
    )
    .bind(action)
    .bind(dev)
    .bind(platform(h))
    .bind(reason)
    .bind(result)
    .bind(seconds)
    .execute(&s.pool)
    .await?;
    Ok(())
}
async fn settings(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let config = policy(&s).await?;
    Ok(Json(json!({"policy":config,"mail":s.cfg.smtp.is_some()})))
}
async fn update(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.admin(&h).await?;
    let cfg: Policy = serde_json::from_value(v["policy"].clone())?;
    if !cfg.valid() {
        return Err(bad("请检查注册额度、递增的风险阈值和验证方式"));
    }
    account::fresh(&s, &h, &me, &v).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE platform SET risk=$1")
        .bind(json!(cfg))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO audit(user_id,action,ip,detail) VALUES($1,'admin.risk.policy',$2,$3)")
        .bind(me.id)
        .bind(ip(&h))
        .bind(json!(cfg))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok())
}
async fn events(S(s): S<State>, h: HeaderMap, Query(p): Query<List>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let data=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'at',at,'action',action,'platform',platform,
        'reason',reason,'result',result,'until',until_at,'released',released_at,'short',left(device,8))
        FROM risk_events WHERE ($1='' OR result=$1) AND ($3 OR action='register' OR reason='cooldown')
        ORDER BY at DESC,id DESC LIMIT 31 OFFSET $2")
        .bind(&p.view).bind(p.offset()).bind(me.system_admin).fetch_all(&s.pool).await?;
    Ok(page(data, &p))
}
async fn release(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.staff(&h).await?;
    let note = required(&v, "reason", 200)?;
    s.rate("release", &me.id.to_string(), 15, 3600).await?;
    let id: Uuid = serde_json::from_value(v["id"].clone())?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT registrations FROM platform FOR UPDATE")
        .fetch_one(&mut *tx)
        .await?;
    s.lock_staff(&mut tx, &me).await?;
    let row=sqlx::query("UPDATE risk_events SET released_at=now(),released_by=$2 WHERE id=$1 AND result='blocked'
        AND released_at IS NULL AND until_at>now() AND reason IN ('quota','cooldown') RETURNING device,reason")
        .bind(id).bind(me.id).fetch_optional(&mut *tx).await?.ok_or_else(||conflict("该限制已解除或已过期"))?;
    let dev: String = row.get("device");
    let why: &str = row.get("reason");
    if why == "quota" {
        if !me.system_admin {
            return Err(denied());
        }
        sqlx::query("INSERT INTO risk_exceptions VALUES($1,now()+interval '24 hours',$2)
          ON CONFLICT(device) DO UPDATE SET expires_at=excluded.expires_at,event_id=excluded.event_id")
          .bind(&dev).bind(id).execute(&mut *tx).await?;
    } else {
        s.redis
            .clone()
            .del::<_, ()>(s.key("verify-lock", &dev))
            .await?;
    }
    sqlx::query("UPDATE risk_events SET released_at=now(),released_by=$2 WHERE device=$1 AND reason=$3 AND released_at IS NULL AND result='blocked' AND until_at>now()")
        .bind(&dev).bind(me.id).bind(why).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.risk.release',$2,$3,$4)",
    )
    .bind(me.id)
    .bind(id.to_string())
    .bind(ip(&h))
    .bind(json!({"reason":note}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/verify/start", post(verify::start))
        .route("/auth/verify/solve", post(verify::solve))
        .route("/auth/register/email", post(registration::send))
        .route("/admin/risk", get(settings).post(update))
        .route("/admin/risk/events", get(events))
        .route("/admin/risk/release", post(release))
}
