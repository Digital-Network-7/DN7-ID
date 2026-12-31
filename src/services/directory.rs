use super::*;

pub(super) async fn stamp(db: &mut sqlx::PgConnection) -> Result<Value> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('cursor',cursor,'floor_cursor',floor_cursor,
      'directory_version',directory_version,'security_version',security_version,
      'verified_at',now(),'poll_after',300,'offline_max_age',86400) FROM application_clock WHERE singleton")
      .fetch_one(db).await?)
}

const QUERY: &str = "SELECT p.id, jsonb_build_object(
   'application_id',p.id,'service_key',p.service_key,'name',p.name,'builtin',p.builtin,
   'icon',CASE WHEN NOT $1 THEN p.icon END,'description',p.description,
   'home',CASE WHEN $1 THEN p.debug_api_url ELSE p.home END,
   'api_url',CASE WHEN $1 THEN p.debug_api_url ELSE p.api_url END,
   'login_enabled',p.login_enabled,'can_call',p.can_call,'can_provide',p.can_provide,
   'status',CASE WHEN p.enabled THEN 'enabled' ELSE 'disabled' END,
   'protocol_version',p.protocol_version,'min_protocol_version',p.min_protocol_version,
   'capabilities',p.capabilities,'security_version',p.security_version,'version',p.version,
   'updated_at',p.changed_at) AS item
   FROM clients p WHERE p.app_type='internal' AND p.debug_parent IS NULL AND
   (NOT $1 OR (p.debug_api_url<>'' AND EXISTS (SELECT FROM clients d
   WHERE d.debug_parent=p.id AND d.enabled AND d.debug_until>now())))";

fn project(s: &State, debug: bool, id: String, mut v: Value) -> Result<Value> {
    v["resource"] = json!(resource(&id, debug));
    v["environment"] = json!(environment(debug));
    if v["builtin"] == true {
        v["api_url"] = json!(s.cfg.issuer);
        v["home"] = json!(s.cfg.issuer);
    } else if v["api_url"] == "" {
        v["api_url"] = json!(
            url::Url::parse(field(&v, "home"))
                .map_err(|_| busy())?
                .origin()
                .ascii_serialization()
        );
    }
    Ok(v)
}
async fn get_one(s: &State, h: &HeaderMap, selector: &str, by_key: bool) -> Result<Json<Value>> {
    let c = caller(s, h).await?;
    let condition = if by_key {
        " AND p.service_key=$2"
    } else {
        " AND p.id=$2"
    };
    let (id, item) = sqlx::query_as::<_, (String, Value)>(&format!("{QUERY}{condition}"))
        .bind(c.debug)
        .bind(selector)
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(project(s, c.debug, id, item)?))
}
pub(super) async fn one(
    S(s): S<State>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    get_one(&s, &h, &id, false).await
}
pub(super) async fn by_key(
    S(s): S<State>,
    h: HeaderMap,
    Path(key): Path<String>,
) -> Result<Json<Value>> {
    get_one(&s, &h, &key, true).await
}

async fn full(s: &State, security: bool) -> Result<Json<Value>> {
    let mut tx = consistent(s).await?;
    let mut body = stamp(&mut tx).await?;
    let rows = sqlx::query_as::<_, (String, Value)>(&format!("{QUERY} ORDER BY p.service_key"))
        .bind(false)
        .fetch_all(&mut *tx)
        .await?;
    if security {
        body["deleted"] = json!(
            sqlx::query_scalar::<_, Value>(
                "SELECT jsonb_build_object('application_id',id,
      'service_key',service_key,'deleted_at',deleted_at) FROM application_registry
      WHERE internal AND deleted_at IS NOT NULL ORDER BY id"
            )
            .fetch_all(&mut *tx)
            .await?
        );
        body["revoked_instances"] = json!(
            sqlx::query_scalar::<_, Value>(
                "SELECT jsonb_build_object('application_id',i.client_id,
      'instance_id',i.id,'jkt',i.jkt,'revoked_at',i.revoked_at) FROM application_instances i
      JOIN clients c ON c.id=i.client_id WHERE i.revoked_at IS NOT NULL AND c.debug_parent IS NULL
      ORDER BY i.id"
            )
            .fetch_all(&mut *tx)
            .await?
        );
    }
    tx.commit().await?;
    body["items"] = Value::Array(
        rows.into_iter()
            .map(|(id, v)| project(s, false, id, v))
            .collect::<Result<Vec<_>>>()?,
    );
    Ok(Json(body))
}
pub(super) async fn all(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    caller(&s, &h).await?.production()?;
    full(&s, false).await
}
pub(super) async fn snapshot(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    caller(&s, &h).await?.production()?;
    full(&s, true).await
}
pub(super) async fn state(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    caller(&s, &h).await?.production()?;
    let mut db = s.pool.acquire().await?;
    Ok(Json(stamp(&mut db).await?))
}

pub(super) fn accepts(origin: &str, callbacks: &[String], manual: &[String], debug: bool) -> bool {
    if debug {
        return callbacks
            .iter()
            .any(|c| url::Url::parse(c).is_ok_and(|u| u.origin().ascii_serialization() == origin));
    }
    clients::service::origin(origin).as_deref() == Some(origin)
        && (manual.iter().any(|m| m == origin)
            || callbacks
                .iter()
                .any(|c| clients::service::origin(c).as_deref() == Some(origin)))
}
#[derive(Deserialize)]
pub(super) struct OriginQuery {
    application_id: String,
    origin: String,
}
pub(super) async fn origin(
    S(s): S<State>,
    h: HeaderMap,
    Json(q): Json<OriginQuery>,
) -> Result<Json<Value>> {
    let caller = caller(&s, &h).await?;
    let row = sqlx::query_as::<_, (Vec<String>, Vec<String>)>(
        "SELECT c.callbacks,p.manual_origins
 FROM live_clients c JOIN clients p ON p.id=coalesce(c.debug_parent,c.id)
 WHERE p.id=$1 AND p.app_type='internal' AND p.can_call AND (c.debug_parent IS NOT NULL)=$2",
    )
    .bind(q.application_id)
    .bind(caller.debug)
    .fetch_optional(&s.pool)
    .await?;
    Ok(Json(
        json!({"allowed":row.is_some_and(|(cb,origins)|accepts(&q.origin,&cb,&origins,caller.debug))}),
    ))
}
