//! Confirm an app-owned UI sign-out. Only an authenticated, registered
//! production app can mint the ticket. Browser metadata is a compatibility
//! check, never an authentication factor.
use super::*;

const RETRY: &str = "browser-signout-retry";

async fn live(s: &State, expected: Uuid) -> Result<bool> {
    let Some(sid) = sqlx::query_scalar::<_, String>("SELECT sid FROM sessions WHERE ref=$1")
        .bind(expected)
        .fetch_optional(&s.pool)
        .await?
    else {
        return Ok(false);
    };
    match s.session_by_hash(&sid).await {
        Ok(_) => Ok(true),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) async fn bind(s: &State, c: &Client, p: &Parameters, q: &mut AuthRequest) -> Result<()> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", p.get("token")))
            .map_err(|_| invalid_token())?,
    );
    match bearer(s, &headers).await {
        Ok(a) => {
            if c.id != a.client.id || c.version != a.client.version {
                return Err(denied());
            }
            a.require_scope("logout")?;
            q.expected = Some(a.me.current);
            q.logout_family = Some(a.picture_ref);
        }
        Err(e)
            if q.custom
                && e.0 == StatusCode::UNAUTHORIZED
                && !p.get("id_token_hint").is_empty() =>
        {
            // A signed hint can confirm that a prior session has ended.
            // It can never authorize deletion, even when its sid matches.
            let expected =
                crate::oidc::logout::ended_hint(s, &c.id, p.get("id_token_hint")).await?;
            if live(s, expected).await? {
                return Err(invalid_token());
            }
            q.expected = Some(expected);
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn current(s: &State, h: &HeaderMap) -> Result<Option<Viewer>> {
    let Some(raw) = session::cookie(s, h, "session") else {
        return Ok(None);
    };
    match s.session_by_hash(&hash(raw)).await {
        Ok(me) => Ok(Some(me)),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => Ok(None),
        Err(e) => Err(e),
    }
}

async fn end(
    s: &State,
    h: &HeaderMap,
    q: &AuthRequest,
    o: &str,
    expected: Uuid,
    me: &Viewer,
) -> Result<&'static str> {
    let family = q.logout_family.ok_or_else(denied)?;
    let mut tx = s.pool.begin().await?;
    let locked = sqlx::query_scalar::<_, i64>(
        "SELECT user_id FROM sessions WHERE sid=$1 AND ref=$2 FOR UPDATE",
    )
    .bind(&me.sid)
    .bind(expected)
    .fetch_optional(&mut *tx)
    .await?;
    if locked.is_none() {
        return Ok("already_ended");
    }
    // Lock base tables, never the SELECT-only live_clients view. Refresh
    // rotates the token digest but keeps the same session-bound family.
    let allowed = sqlx::query(
        "SELECT c.id FROM clients c
        JOIN access_tokens t ON t.client_id=c.id
        JOIN grants g ON g.client_id=c.id AND g.user_id=$1
        WHERE c.id=$2 AND c.version=$3 AND c.enabled AND c.app_type='internal'
          AND c.debug_parent IS NULL AND g.revoked_at IS NULL
          AND t.sid=$4 AND t.family=$5 AND t.expires_at>now()
          AND 'logout'=ANY(t.scopes) FOR SHARE OF c,t,g",
    )
    .bind(me.id)
    .bind(&q.client_id)
    .bind(q.version)
    .bind(&me.sid)
    .bind(family)
    .fetch_optional(&mut *tx)
    .await?;
    if allowed.is_none() {
        return Err(denied());
    }
    sqlx::query("WITH removed AS (DELETE FROM sessions WHERE sid=$1 AND ref=$2 RETURNING user_id)
       INSERT INTO audit(user_id,action,target,detail) SELECT user_id,'app.logout',$3,$4 FROM removed")
        .bind(&me.sid).bind(expected).bind(&q.client_id)
        .bind(json!({"origin":o,"method":"custom","device":rules::device(head(h,"user-agent"))}))
        .execute(&mut *tx).await?;
    tx.commit().await?;
    s.redis
        .clone()
        .del::<_, ()>(s.key("active", &me.sid))
        .await?;
    // Do not set or clear a cookie here. An out-of-order response must
    // not overwrite the cookie of a newly signed-in browser session.
    Ok("signed_out")
}

async fn resolve(s: &State, h: &HeaderMap, o: &str, key: &str) -> Result<Value> {
    let Some(data) = s.lookup(SIGNOUT, key, false).await? else {
        // A lost response can only be replayed for the same origin and
        // while the original single-use server receipt is still live.
        let prior = s
            .lookup(RETRY, key, false)
            .await?
            .ok_or_else(invalid_ticket)?;
        let receipt = field(&prior, "receipt");
        if prior["origin"] != o || s.lookup(RECEIPT, receipt, false).await?.is_none() {
            return Err(invalid_ticket());
        }
        s.authz_step(h, "logout").await?;
        return Ok(json!({"status":"complete","receipt":receipt}));
    };
    let q: AuthRequest = serde_json::from_value(data)?;
    let expected = q.expected.ok_or_else(invalid_ticket)?;
    if !q.embedded
        || !q.custom
        || q.mode != Some(AppType::Internal)
        || parent(s, &q.redirect_uri)? != o
    {
        return Err(denied());
    }
    let c = checked(s, &q).await?;
    if c.debug_parent.is_some() {
        return Err(denied());
    }
    s.authz_step(h, "logout").await?;
    let viewer = current(s, h).await?;
    if viewer.is_none() && live(s, expected).await? {
        return Err(denied());
    }
    s.take(SIGNOUT, key).await?;
    let reason = match viewer {
        Some(me) if me.current != expected => "session_changed",
        Some(me) => end(s, h, &q, o, expected, &me).await?,
        None => "already_ended",
    };
    let reply = issue(
        s,
        &q,
        key,
        json!({"action":"logout","ended":reason!="session_changed","reason":reason}),
    )
    .await?;
    s.put(
        RETRY,
        key,
        &json!({"origin":o,"receipt":reply["receipt"]}),
        60,
    )
    .await?;
    Ok(reply)
}

pub(super) async fn confirm(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Response> {
    let o = caller(&s, &h)?;
    if let Some(r) = sdk_upgrade(&v, &o)? {
        return Ok(r);
    }
    if v["confirmed"] != true {
        return Err(bad("请先确认退出登录"));
    }
    let key = required(&v, "request", 43)?;
    if key.len() != 43 || !verifier(key) {
        return Err(invalid_ticket());
    }
    s.authz_input(&h).await?;
    let reply = resolve(&s, &h, &o, key).await?;
    let mut response = Json(reply).into_response();
    cors(&mut response, &o)?;
    Ok(response)
}
