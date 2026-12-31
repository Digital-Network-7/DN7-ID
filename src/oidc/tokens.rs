use super::*;

fn ended(e: Error) -> Error {
    if e.0 == StatusCode::UNAUTHORIZED {
        invalid_grant()
    } else {
        e
    }
}
fn withdrawn() -> Error {
    Error(
        StatusCode::BAD_REQUEST,
        "grant_access_denied",
        "当前账号没有此应用的访问权限",
    )
}

pub(super) async fn token(
    S(s): S<State>,
    Extension(mode): Extension<AppType>,
    h: HeaderMap,
    Form(f): Form<FormData>,
) -> Result<Json<Value>> {
    let c = authenticate_for(&s, &h, &f, mode).await?;
    match f.grant_type.as_str() {
        "" => Err(bad("缺少授权类型")),
        "refresh_token" if mode == AppType::Internal && f.refresh_token.is_empty() => {
            Err(bad("缺少刷新令牌"))
        }
        "refresh_token" if mode == AppType::Internal => renew(&s, &c, &f.refresh_token).await,
        "authorization_code"
            if f.code.is_empty() || f.redirect_uri.is_empty() || f.code_verifier.is_empty() =>
        {
            Err(bad("缺少换码参数"))
        }
        "authorization_code" => exchange(&s, &c, &f).await,
        _ => Err(Error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "不支持此授权类型",
        )),
    }
}

async fn exchange(s: &State, c: &Client, f: &FormData) -> Result<Json<Value>> {
    if !verifier(&f.code_verifier) || f.code.len() != 43 {
        return Err(invalid_grant());
    }
    // A replay must match all original exchange inputs, not just a code.
    let challenge = hash(&f.code_verifier);
    let fingerprint = hash(&json!([c.id, f.code, f.redirect_uri, challenge]).to_string());
    let Some(code) = s.lookup("code", &f.code, false).await? else {
        return reject_duplicate(s, &c.id, &fingerprint).await;
    };
    if field(&code, "id") != c.id
        || code["mode"] != json!(c.app_type)
        || field(&code, "sub").is_empty()
        || code["version"] != c.version
        || field(&code, "redirect") != f.redirect_uri
        || !equal(field(&code, "challenge"), &challenge)
    {
        return Err(invalid_grant());
    }
    let binding = Uuid::parse_str(field(&code, "binding")).map_err(|_| invalid_grant())?;
    let me = s
        .session_by_hash(field(&code, "sid"))
        .await
        .map_err(ended)?;
    if !s.admits(c, me.id).await? {
        return Err(if c.app_type == AppType::Internal {
            withdrawn()
        } else {
            invalid_grant()
        });
    }
    if c.required_scopes.iter().any(|s| s == "email") && me.email.is_none() {
        return Err(invalid_grant());
    }
    let revision = code["revision"].as_i64().ok_or_else(invalid_grant)?;
    let granted: Vec<String> = serde_json::from_value(code["scopes"].clone())?;
    if c.debug_parent.is_some() && !granted.iter().all(|v| DEBUG_SCOPES.contains(&v.as_str())) {
        return Err(invalid_grant());
    }
    let raw = opaque();
    let refresh = (c.app_type == AppType::Internal).then(opaque);
    let mut tx = s.pool.begin().await?;
    // The transaction advisory lock spans GETDEL and commit, so a concurrent duplicate sees
    // the grant issued by the first request, even when both arrive together.
    lock_code(&mut tx, &fingerprint).await?;
    if s.lookup("code", &f.code, true).await?.is_none() {
        return revoke_duplicate(tx, &c.id, &fingerprint).await;
    }
    // Match the lock order used when an application or a whole session signs out.
    sqlx::query("SELECT sid FROM sessions WHERE sid=$1 FOR KEY SHARE")
        .bind(&me.sid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(invalid_grant)?;
    let issued=sqlx::query_as::<_,(DateTime<Utc>,Vec<String>)>(
        "INSERT INTO access_tokens(digest,sid,client_id,scopes,expires_at,refresh_digest,code_digest)
         SELECT $1,se.sid,c.id,$4::text[],
                LEAST(se.expires_at,c.debug_until,now()+interval '15 minutes'),$6,$7
           FROM sessions se JOIN clients c ON c.id=$3
           JOIN grants g ON g.client_id=c.id AND g.user_id=se.user_id
           JOIN app_sessions a ON a.sid=se.sid AND a.client_id=c.id
          WHERE se.sid=$2 AND c.version=$5 AND c.enabled AND a.binding=$8
            AND EXISTS (SELECT FROM live_clients live WHERE live.id=c.id)
            AND g.revoked_at IS NULL AND (c.app_type='internal' OR
               (g.revision=$9 AND array_remove($4::text[],'openid') <@ g.approved AND c.required_scopes <@ $4::text[]))
            AND se.expires_at>now() AND se.last_seen>now()-CASE WHEN se.remembered THEN interval '7 days' ELSE interval '30 minutes' END
          FOR SHARE OF c,g,a
          RETURNING expires_at,scopes")
        .bind(hash(&raw)).bind(&me.sid).bind(&c.id).bind(&granted).bind(c.version)
        .bind(refresh.as_deref().map(hash)).bind(&fingerprint).bind(binding).bind(revision)
        .fetch_optional(&mut *tx).await?.ok_or_else(invalid_grant)?;
    let (expires, scopes) = issued;
    let now = Utc::now().timestamp();
    let mut claims = json!({"iss":c.app_type.issuer(&s.cfg),"sub":code["sub"],"aud":c.id,
        "exp":(now+300).min(expires.timestamp()),"iat":now,"auth_time":code["auth_time"]});
    if c.app_type == AppType::Internal {
        claims["sid"] = json!(me.current)
    }
    if !field(&code, "nonce").is_empty() {
        claims["nonce"] = code["nonce"].clone();
    }
    let jwt = sign(&s.cfg, claims, "JWT").await?;
    tx.commit().await?;
    let mut output = json!({"access_token":raw,"token_type":"Bearer","expires_in":expires.timestamp()-now,
            "scope":scopes.join(" "),"id_token":jwt});
    if let Some(token) = refresh {
        output["refresh_token"] = json!(token);
    }
    Ok(Json(output))
}
async fn lock_code(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    fingerprint: &str,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(fingerprint)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
async fn reject_duplicate(s: &State, client: &str, fingerprint: &str) -> Result<Json<Value>> {
    let mut tx = s.pool.begin().await?;
    lock_code(&mut tx, fingerprint).await?;
    revoke_duplicate(tx, client, fingerprint).await
}
async fn revoke_duplicate(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    client: &str,
    fingerprint: &str,
) -> Result<Json<Value>> {
    sqlx::query("DELETE FROM access_tokens WHERE client_id=$1 AND code_digest=$2")
        .bind(client)
        .bind(fingerprint)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Err(invalid_grant())
}

async fn renew(s: &State, c: &Client, token: &str) -> Result<Json<Value>> {
    if token.len() != 43 {
        return Err(invalid_grant());
    }
    let previous = hash(token);
    let sid: Option<String> = sqlx::query_scalar(
        "SELECT sid FROM access_tokens WHERE refresh_digest=$1 AND client_id=$2",
    )
    .bind(&previous)
    .bind(&c.id)
    .fetch_optional(&s.pool)
    .await?;
    if let Some(sid) = sid {
        let me = s.session_by_hash(&sid).await.map_err(ended)?;
        if !s.admits(c, me.id).await? {
            return Err(withdrawn());
        }
        let raw = opaque();
        let fresh = opaque();
        let mut tx = s.pool.begin().await?;
        let updated=sqlx::query_as::<_,(DateTime<Utc>,Vec<String>,Uuid)>(
            "UPDATE access_tokens t SET digest=$3,refresh_digest=$4,
                scopes=ARRAY(SELECT x FROM unnest(t.scopes) AS x WHERE x IN ('openid','profile','groups','logout') OR x=ANY(g.approved)),
                expires_at=LEAST(se.expires_at,c.debug_until,now()+interval '15 minutes')
            FROM sessions se,live_clients c,grants g
            WHERE t.refresh_digest=$1 AND t.client_id=$2 AND se.sid=t.sid AND c.id=t.client_id AND c.version=$5
              AND c.enabled AND c.app_type='internal' AND g.revoked_at IS NULL AND g.user_id=se.user_id AND g.client_id=t.client_id AND se.expires_at>now()
              AND se.last_seen>now()-CASE WHEN se.remembered THEN interval '7 days' ELSE interval '30 minutes' END
            RETURNING t.expires_at,t.scopes,t.family")
            .bind(&previous).bind(&c.id).bind(hash(&raw)).bind(hash(&fresh)).bind(c.version)
            .fetch_optional(&mut *tx).await?;
        if let Some((deadline, scopes, family)) = updated {
            sqlx::query("INSERT INTO consumed_refresh(digest,family) VALUES($1,$2)")
                .bind(&previous)
                .bind(family)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(Json(
                json!({"access_token":raw,"refresh_token":fresh,"token_type":"Bearer",
                 "expires_in":(deadline.timestamp()-Utc::now().timestamp()).max(0),"scope":scopes.join(" ")}),
            ));
        }
        tx.rollback().await?;
    }
    // Only a previously consumed value belonging to this client can revoke
    // its own active family. Cascades expire the replay history with it.
    sqlx::query(
        "DELETE FROM access_tokens t USING consumed_refresh r
        WHERE r.digest=$1 AND r.family=t.family AND t.client_id=$2",
    )
    .bind(previous)
    .bind(&c.id)
    .execute(&s.pool)
    .await?;
    Err(invalid_grant())
}

pub(crate) async fn sign(cfg: &Arc<Config>, claims: Value, typ: &'static str) -> Result<String> {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(cfg.kid.clone());
    header.typ = Some(typ.to_owned());
    let cfg = cfg.clone();
    tokio::task::spawn_blocking(move || jsonwebtoken::encode(&header, &claims, &cfg.signing))
        .await
        .map_err(|_| busy())?
        .map_err(|_| busy())
}
