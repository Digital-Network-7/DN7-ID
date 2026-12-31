//! Each internal application may have one separately revocable local client.
//! Its secret is recoverable by a system administrator, but never projected by a list query.
use super::*;
use url::{Host, Url};

fn local_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private(),
        Some(Host::Ipv6(ip)) => ip.is_loopback() || ip.is_unique_local(),
        None => false,
    }
}

pub(super) fn ordinary_callback(uri: &str, local_server: bool) -> bool {
    if !rules::valid_callback(uri, local_server) {
        return false;
    }
    // Only a standalone local issuer can use development routes without
    // creating separate credentials. Production registrations stay public.
    local_server
        || Url::parse(uri).is_ok_and(|url| {
            if local_host(&url) {
                return false;
            }
            match url.host() {
                Some(Host::Domain(name)) => {
                    let name = name.trim_end_matches('.');
                    name != "localhost" && !name.ends_with(".localhost")
                }
                Some(Host::Ipv4(ip)) => !ip.is_unspecified() && !ip.is_link_local(),
                Some(Host::Ipv6(ip)) => {
                    !ip.is_unspecified() && !ip.is_unicast_link_local() && ip.to_ipv4().is_none()
                }
                None => false,
            }
        })
}

fn local_callback(uri: &str) -> bool {
    if !rules::valid_callback(uri, false) {
        return false;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    // URL parsing canonicalizes short/octal IPv4 and encoded authorities.
    // Require explicit literals on registration. Exchange uses the original
    // exact URI including port, path, and query.
    let Some((_, rest)) = uri.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if !local_host(&url)
        || url.port() == Some(0)
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return false;
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => authority
            .split(':')
            .next()
            .is_some_and(|s| s == ip.to_string()),
        Some(Host::Ipv6(_)) => authority.starts_with('['),
        Some(Host::Domain(_)) => authority
            .split(':')
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("localhost")),
        None => false,
    }
}

pub(super) fn callbacks(input: Option<Vec<String>>) -> Result<Vec<String>> {
    const MESSAGE: &str = "请登记 1 至 32 个本机或局域网 HTTPS 回调地址";
    let mut urls = input.ok_or_else(|| bad(MESSAGE))?;
    if !(1..=32).contains(&urls.len()) || !urls.iter().all(|uri| local_callback(uri)) {
        return Err(bad(MESSAGE));
    }
    urls.sort();
    urls.dedup();
    Ok(urls)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    action: String,
    callbacks: Option<Vec<String>>,
}

#[derive(sqlx::FromRow)]
struct Existing {
    id: String,
    callbacks: Vec<String>,
    expired: bool,
}

async fn revoke_sessions(db: &mut sqlx::PgConnection, id: &str) -> Result<()> {
    sqlx::query("DELETE FROM access_tokens WHERE client_id=$1")
        .bind(id)
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM app_sessions WHERE client_id=$1")
        .bind(id)
        .execute(&mut *db)
        .await?;
    Ok(())
}

async fn create(
    s: &State,
    db: &mut sqlx::PgConnection,
    parent: &str,
    urls: Vec<String>,
) -> Result<Value> {
    let id = format!("dn7_dev_{}", Uuid::new_v4().simple());
    let secret = opaque();
    sqlx::query(
        "INSERT INTO clients(id,product,name,icon,accent,description,app_type,policy,
                             home,callbacks,enabled,secret_hash,debug_parent,debug_until,debug_secret)
         SELECT $2,product,name,icon,accent,description,'internal','open',
                $3,$4,true,$5,id,now()+interval '30 days',$6
           FROM clients WHERE id=$1 AND app_type='internal' AND debug_parent IS NULL
         RETURNING id",
    )
    .bind(parent).bind(&id).bind(&urls[0]).bind(&urls).bind(hash(&secret))
    .bind(s.seal(&format!("debug:{id}"),secret.as_bytes())?)
    .fetch_one(db).await?;
    Ok(json!({"id":id,"secret":secret}))
}

async fn update(
    s: &State,
    db: &mut sqlx::PgConnection,
    current: Existing,
    action: &str,
    input: Option<Vec<String>>,
) -> Result<Value> {
    let id = current.id;
    let context = format!("debug:{id}");
    let mut invalidate = false;
    match action {
        "save" | "enable" => {
            let enable = action == "enable";
            if enable && current.expired {
                return Err(conflict("调试凭据已过期，请先续期"));
            }
            let urls = if enable && input.is_none() {
                current.callbacks.clone()
            } else {
                callbacks(input)?
            };
            invalidate = urls != current.callbacks;
            sqlx::query(
                "UPDATE clients SET callbacks=$2,home=$3,enabled=enabled OR $4,
                    version=version+1 WHERE id=$1",
            )
            .bind(&id)
            .bind(&urls)
            .bind(&urls[0])
            .bind(enable)
            .execute(&mut *db)
            .await?;
        }
        "disable" => {
            invalidate = true;
            sqlx::query("UPDATE clients SET enabled=false,version=version+1 WHERE id=$1")
                .bind(&id)
                .execute(&mut *db)
                .await?;
        }
        "renew" => {
            // Extending a credential after a gap cannot reactivate past
            // sessions, authorization requests or unredeemed codes.
            invalidate = current.expired;
            sqlx::query("UPDATE clients SET debug_until=now()+interval '30 days',version=version+1 WHERE id=$1")
                .bind(&id).execute(&mut *db).await?;
        }
        "rotate" => {
            let secret = opaque();
            sqlx::query(
                "UPDATE clients SET secret_hash=$2,debug_secret=$3,version=version+1,
                           previous_hash=NULL,previous_until=NULL WHERE id=$1",
            )
            .bind(&id)
            .bind(hash(&secret))
            .bind(s.seal(&context, secret.as_bytes())?)
            .execute(&mut *db)
            .await?;
            revoke_sessions(db, &id).await?;
            return Ok(json!({"id":id,"secret":secret}));
        }
        "reveal" => {}
        _ => return Err(bad("请选择操作")),
    }
    if invalidate {
        revoke_sessions(db, &id).await?;
    }
    if matches!(action, "reveal" | "enable") {
        let encrypted =
            sqlx::query_scalar::<_, String>("SELECT debug_secret FROM clients WHERE id=$1")
                .bind(&id)
                .fetch_one(db)
                .await?;
        let secret = String::from_utf8(s.open(&context, &encrypted)?).map_err(|_| busy())?;
        return Ok(json!({"id":id,"secret":secret}));
    }
    Ok(json!({"ok":true}))
}

pub(super) async fn manage(
    S(s): S<State>,
    h: HeaderMap,
    Json(input): Json<Value>,
) -> Result<Json<Value>> {
    let admin = s.admin(&h).await?;
    let Request {
        id,
        action,
        callbacks: input,
    } = serde_json::from_value(input)?;
    if input.is_some() && !matches!(action.as_str(), "enable" | "save") {
        return Err(bad("请选择操作"));
    }
    let mut tx = s.pool.begin().await?;
    // Administrator revocation and credential disclosure cannot interleave.
    sqlx::query("SELECT id FROM users WHERE id=$1 AND system_admin FOR SHARE")
        .bind(admin.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;
    // Lock the parent before reading or creating the unique child. Never
    // accept the child ID itself as a management target.
    sqlx::query("SELECT id FROM clients WHERE id=$1 AND app_type='internal' AND debug_parent IS NULL FOR UPDATE")
        .bind(&id).fetch_optional(&mut *tx).await?.ok_or_else(denied)?;
    let current = sqlx::query_as::<_, Existing>(
        "SELECT id,callbacks,debug_until<=clock_timestamp() AS expired
         FROM clients WHERE debug_parent=$1 FOR UPDATE",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    let response = match current {
        None if action == "enable" => create(&s, &mut tx, &id, callbacks(input)?).await?,
        None => return Err(conflict("请先启用本地调试")),
        Some(client) => update(&s, &mut tx, client, &action, input).await?,
    };
    sqlx::query("INSERT INTO audit(user_id,action,target,ip) VALUES($1,$2,$3,$4)")
        .bind(admin.id)
        .bind(format!("admin.client.debug.{action}"))
        .bind(&id)
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(response))
}
