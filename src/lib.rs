//! DN7 ID. All privileged decisions are made by the server.
mod account;
mod admin;
mod appeals;
mod auth;
mod clients;
mod codes;
mod config;
pub mod database;
pub mod deploy;
mod history;
pub mod jobs;
mod locale;
mod mail;
#[cfg(test)]
mod mail_tests;
mod oidc;
mod outbound;
mod pagination;
mod protection;
mod protocol;
use protection::{PasswordPool, WATCH_LIFE, fresh_watch, network, network_of, source};
#[cfg(test)]
mod protection_tests;
pub mod recovery;
mod registry;
mod risk;
pub mod rules;
mod security;
mod services;
mod session;
mod stepup;
pub use config::Config;
#[cfg(feature = "embedded-ui")]
mod embedded;
mod error;
use error::*;
mod crypto;
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use crypto::{equal, hash, opaque};
use redis::{
    AsyncCommands,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{net::SocketAddr, sync::Arc, time::Duration};
#[cfg(not(feature = "embedded-ui"))]
use tower_http::services::{ServeDir, ServeFile};
use tower_http::{compression::CompressionLayer, timeout::TimeoutLayer};
use uuid::Uuid;
use webauthn_rs::prelude::{Webauthn, WebauthnBuilder};

use pagination::{List, page};

#[derive(Clone)]
pub struct State {
    pub pool: PgPool,
    pub cfg: Arc<Config>,
    redis: ConnectionManager,
    admissions: Arc<protection::Admissions>,
    webauthn: Arc<Webauthn>,
    passwords: Arc<PasswordPool>,
    appeal_slots: Arc<tokio::sync::Semaphore>,
    media_slots: Arc<tokio::sync::Semaphore>,
    managed_holder: Arc<tokio::sync::Mutex<Option<Arc<services::proof::Holder>>>>,
    dummy: Arc<str>,
}
impl State {
    pub async fn connect(cfg: Config) -> anyhow::Result<Self> {
        let origin = url::Url::parse(&cfg.issuer)?;
        let webauthn = WebauthnBuilder::new(origin.host_str().unwrap(), &origin)?
            .rp_name("DN7 ID")
            .build()?;
        let pool = PgPoolOptions::new()
            .max_connections(24)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(4))
            .after_connect(|c, _| {
                Box::pin(async move {
                    sqlx::query("SET statement_timeout = '12s'")
                        .execute(&mut *c)
                        .await?;
                    sqlx::query("SET TIME ZONE 'Asia/Shanghai'")
                        .execute(c)
                        .await?;
                    Ok(())
                })
            })
            .connect(&cfg.database)
            .await?;
        database::prepare(&pool, cfg.local).await?;
        let redis_client = redis::Client::open(cfg.redis.as_str())?;
        let redis = ConnectionManager::new_with_config(
            redis_client.clone(),
            ConnectionManagerConfig::new()
                .set_connection_timeout(Duration::from_secs(3))
                .set_response_timeout(Duration::from_secs(2)),
        )
        .await?;
        let dummy = tokio::task::spawn_blocking(|| crypto::hash_sync(&opaque()))
            .await?
            .map_err(|_| anyhow::anyhow!("password initialization failed"))?;
        Ok(Self {
            pool,
            cfg: Arc::new(cfg),
            redis,
            admissions: Arc::new(protection::Admissions::new(redis_client)),
            webauthn: Arc::new(webauthn),
            passwords: Arc::new(PasswordPool::new()),
            appeal_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            media_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            managed_holder: Default::default(),
            dummy: dummy.into(),
        })
    }
    fn key(&self, kind: &str, k: &str) -> String {
        format!("{}:{kind}:{}", self.cfg.namespace, hash(k))
    }
    async fn put(&self, kind: &str, k: &str, data: &Value, seconds: u64) -> Result<()> {
        let name = self.key(kind, k);
        let v = self.seal(&name, &serde_json::to_vec(data)?)?;
        self.redis
            .clone()
            .set_ex::<_, _, ()>(name, v, seconds)
            .await?;
        Ok(())
    }
    async fn lookup(&self, kind: &str, k: &str, take: bool) -> Result<Option<Value>> {
        let name = self.key(kind, k);
        let v: Option<String> = redis::cmd(if take { "GETDEL" } else { "GET" })
            .arg(&name)
            .query_async(&mut self.redis.clone())
            .await?;
        match v {
            Some(v) => Ok(Some(serde_json::from_slice(&self.open(&name, &v)?)?)),
            None => Ok(None),
        }
    }
    async fn take(&self, kind: &str, k: &str) -> Result<Value> {
        if k.len() < 16 || k.len() > 180 {
            return Err(invalid_ticket());
        }
        self.lookup(kind, k, true).await?.ok_or_else(invalid_ticket)
    }
    async fn ticket(&self, kind: &str, data: &Value, seconds: u64) -> Result<String> {
        let t = opaque();
        self.put(kind, &t, data, seconds).await?;
        Ok(t)
    }
    async fn rate(&self, bucket: &str, key: &str, limit: i64, seconds: i64) -> Result<i64> {
        let subnet = key.parse::<std::net::IpAddr>().ok().map(network_of);
        let key = subnet.as_deref().unwrap_or(key);
        let count = self.rate_exact(bucket, key, limit, seconds).await?;
        if let Some(parent) = protection::ipv6_parent(key) {
            let scale = protection::IPV6_SCALE;
            let total = self
                .rate_exact(bucket, &parent, limit.saturating_mul(scale), seconds)
                .await?;
            return Ok(count.max(1 + (total - 1) / scale));
        }
        Ok(count)
    }
    async fn rate_exact(&self, bucket: &str, key: &str, limit: i64, seconds: i64) -> Result<i64> {
        let name = self.key(bucket, key);
        let mut c = self.redis.clone();
        let (count,): (i64,) = redis::pipe()
            .atomic()
            .cmd("INCR")
            .arg(&name)
            .cmd("EXPIRE")
            .arg(&name)
            .arg(seconds)
            .arg("NX")
            .ignore()
            .query_async(&mut c)
            .await?;
        if count > limit {
            return Err(slow());
        }
        Ok(count)
    }
    async fn audit(
        &self,
        uid: Option<i64>,
        action: &str,
        target: Option<&str>,
        ip: &str,
        detail: Value,
    ) -> Result<()> {
        sqlx::query("INSERT INTO audit(user_id,action,target,ip,detail) VALUES ($1,$2,$3,$4,$5)")
            .bind(uid)
            .bind(action)
            .bind(target)
            .bind(ip)
            .bind(detail)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
fn head<'h>(h: &'h HeaderMap, k: &str) -> &'h str {
    h.get(k).and_then(|s| s.to_str().ok()).unwrap_or_default()
}
fn ip(h: &HeaderMap) -> &str {
    head(h, "x-dn7-peer")
}
async fn guard(
    axum::extract::State(st): axum::extract::State<State>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|p| p.0.ip());
    let address = if req.uri().path() == "/healthz" {
        peer
    } else {
        match source(peer, st.cfg.trusted_proxy, req.headers()) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        }
    };
    let addr = address
        .map(|a| a.to_string())
        .unwrap_or_else(|| "local".into());
    let budget = address.map(network_of).unwrap_or_else(|| "local".into());
    req.headers_mut()
        .insert("x-dn7-network", HeaderValue::from_str(&budget).unwrap());
    req.headers_mut()
        .insert("x-dn7-peer", HeaderValue::from_str(&addr).unwrap());
    let region = if peer.is_some() && peer == st.cfg.trusted_proxy {
        head(req.headers(), "x-dn7-region")
            .chars()
            .take(64)
            .collect::<String>()
    } else {
        String::new()
    };
    req.headers_mut().remove("x-dn7-region");
    if !region.is_empty()
        && let Ok(v) = HeaderValue::from_str(&region)
    {
        req.headers_mut().insert("x-dn7-region", v);
    }
    // These markers are only set after validating a custom browser request.
    req.headers_mut().remove("x-dn7-direct");
    req.headers_mut().remove("x-dn7-app");
    req.headers_mut().remove("x-dn7-login-origin");
    let url = req.uri().path();
    let protocol = url.starts_with("/oauth/") || url.starts_with("/oidc/");
    let api = url.starts_with("/api/") || protocol || url == "/logout";
    let token_response = matches!(url, "/oauth/token" | "/oidc/token" | "/api/v1/app/token");
    let end_session = url == "/logout";
    let asset = url.starts_with("/assets/");
    let package = url.starts_with("/sdk/crates/dn7-id-sdk/") && url.ends_with("/download");
    let embed = matches!(url, "/embed/login" | "/embed/logout");
    let (frame, icon) =
        if (embed || url == "/authorize") && matches!(*req.method(), Method::GET | Method::HEAD) {
            oidc::page_sources(&st, req.uri()).await.unwrap_or_default()
        } else {
            (None, None)
        };
    let browser_cors = matches!(
        url,
        "/api/v1/auth/silent" | "/api/v1/auth/direct" | "/api/v1/auth/direct/logout"
    ) && matches!(*req.method(), Method::POST | Method::OPTIONS);
    let guide = url == "/docs" && matches!(*req.method(), Method::GET | Method::HEAD);
    let machine = protocol || url.starts_with("/api/v1/app/");
    let write = !matches!(*req.method(), Method::GET | Method::HEAD);
    let browser_write = api && !machine && !end_session && !browser_cors && write;
    let invalid = browser_write
        && (head(req.headers(), "origin") != st.cfg.issuer
            || head(req.headers(), "x-dn7-request") != "1");
    let mut response = if invalid || (embed && frame.is_none()) {
        denied().into_response()
    } else {
        next.run(req).await
    };
    if asset && head(response.headers(), "content-type").starts_with("text/html") {
        response = StatusCode::NOT_FOUND.into_response();
    }
    let status = response.status();
    if api
        && (status.is_client_error() || status.is_server_error())
        && !head(response.headers(), "content-type").starts_with("application/json")
    {
        response = Error(
            status,
            "invalid_request",
            match status {
                StatusCode::PAYLOAD_TOO_LARGE => "提交的数据过大",
                StatusCode::METHOD_NOT_ALLOWED => "该接口不支持所用的请求方法",
                StatusCode::REQUEST_TIMEOUT => "操作超时，请重试",
                _ => "请求格式不正确",
            },
        )
        .into_response();
    }
    let headers = response.headers_mut();
    if token_response {
        headers.insert("pragma", HeaderValue::from_static("no-cache"));
    }
    headers.insert("x-request-id", HeaderValue::from_str(&request_id).unwrap());
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    const CSP: &str = "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; img-src 'self' data:; media-src 'self' data:; font-src 'self'; form-action 'self'; style-src 'self' 'unsafe-inline'";
    let (framing, policy) = if guide {
        let policy = CSP.replace("frame-ancestors 'none'", "frame-ancestors 'self'");
        ("SAMEORIGIN", HeaderValue::from_str(&policy).unwrap())
    } else {
        ("DENY", HeaderValue::from_static(CSP))
    };
    if status.is_success() && (frame.is_some() || icon.is_some()) {
        let mut scoped = CSP.to_owned();
        if let Some(origin) = frame {
            scoped = scoped.replace(
                "frame-ancestors 'none'",
                &format!("frame-ancestors {origin}"),
            );
        } else {
            headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
        }
        if let Some(src) = icon {
            scoped = scoped.replace(
                "img-src 'self' data:;",
                &format!("img-src 'self' data: {src};"),
            );
        }
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&scoped).unwrap_or_else(|_| HeaderValue::from_static(CSP)),
        );
    } else {
        headers.insert("x-frame-options", HeaderValue::from_static(framing));
        headers.insert("content-security-policy", policy);
    }
    if !st.cfg.local {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    headers.insert(
        "cache-control",
        HeaderValue::from_static(if api || embed {
            "no-store"
        } else if (asset || package) && status.is_success() {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    response
}
async fn health(axum::extract::State(st): axum::extract::State<State>) -> Result<Json<Value>> {
    sqlx::query("SELECT 1").execute(&st.pool).await?;
    redis::cmd("PING")
        .query_async::<String>(&mut st.redis.clone())
        .await?;
    Ok(Json(json!({"status":"ok"})))
}
pub fn app(st: State) -> Router {
    #[cfg(not(feature = "embedded-ui"))]
    let files = ServeDir::new(&st.cfg.assets)
        .fallback(ServeFile::new(format!("{}/index.html", st.cfg.assets)));
    Router::new()
        .route("/healthz", get(health))
        .route("/protocol/v1/{name}", get(protocol::asset))
        .merge(oidc::routes())
        .merge(registry::routes())
        .nest(
            "/api/v1",
            session::routes()
                .merge(auth::routes())
                .merge(risk::routes())
                .merge(codes::routes())
                .merge(appeals::routes())
                .merge(account::routes())
                .merge(admin::routes())
                .merge(security::routes())
                .merge(stepup::routes())
                .merge(clients::routes())
                .merge(services::routes())
                .merge(jobs::routes())
                .merge(mail::routes()),
        )
        .fallback(move |req: Request| {
            #[cfg(not(feature = "embedded-ui"))]
            let mut files = files.clone();
            async move {
                let path = req.uri().path();
                if path.starts_with("/protocol/")
                    || path.starts_with("/sdk/")
                    || path.starts_with("/api/")
                    || path.starts_with("/oauth/")
                    || path.starts_with("/oidc/")
                    || path.starts_with("/.well-known/")
                    || matches!(path, "/api" | "/oauth" | "/oidc")
                {
                    return Error(StatusCode::NOT_FOUND, "not_found", "接口不存在").into_response();
                }
                #[cfg(feature = "embedded-ui")]
                {
                    embedded::serve(req)
                }
                #[cfg(not(feature = "embedded-ui"))]
                match files.try_call(req).await {
                    Ok(v) => v.into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                }
            }
        })
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(25),
        ))
        .layer(CompressionLayer::new())
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st)
}
