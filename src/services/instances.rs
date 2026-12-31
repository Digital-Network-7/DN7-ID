use super::*;

pub(super) async fn bind(
    db: &mut sqlx::PgConnection,
    client: &str,
    jkt: &str,
    label: &str,
    requested: Option<Uuid>,
) -> Result<Uuid> {
    // Serialize registration per client, never across requests to other applications.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,14014))")
        .bind(client)
        .execute(&mut *db)
        .await?;
    if let Some((id,revoked))=sqlx::query_as::<_,(Uuid,bool)>(
    "SELECT id,revoked_at IS NOT NULL FROM application_instances WHERE client_id=$1 AND jkt=$2 FOR UPDATE")
    .bind(client).bind(jkt).fetch_optional(&mut *db).await?{
    if revoked || requested.is_some_and(|v|v!=id){return Err(denied())}
    sqlx::query("UPDATE application_instances SET last_seen=now(),label=coalesce(nullif($2,''),label)
            WHERE id=$1 AND (last_seen<now()-interval '5 minutes' OR ($2<>'' AND label<>$2))")
      .bind(id).bind(label).execute(&mut *db).await?;
    return Ok(id)
 }
    if requested.is_some() {
        return Err(denied());
    }
    let id=sqlx::query_scalar::<_,Uuid>("INSERT INTO application_instances(client_id,jkt,label)
   SELECT $1,$2,$3 WHERE (SELECT count(*) FROM application_instances WHERE client_id=$1 AND revoked_at IS NULL)<256
   RETURNING id").bind(client).bind(jkt).bind(label).fetch_optional(&mut *db).await?.ok_or_else(slow)?;
    sqlx::query(
        "INSERT INTO audit(action,target,detail) VALUES('application.instance_registered',$1,$2)",
    )
    .bind(client)
    .bind(json!({"instance_id":id}))
    .execute(&mut *db)
    .await?;
    Ok(id)
}
pub(super) async fn list(
    S(s): S<State>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('instance_id',i.id,'label',i.label,'created_at',i.created_at,
   'last_seen',i.last_seen,'revoked_at',i.revoked_at,'debug',c.debug_parent IS NOT NULL,
   'status',CASE WHEN i.revoked_at IS NOT NULL THEN 'revoked' WHEN i.last_seen<now()-interval '30 days' THEN 'offline' ELSE 'active' END)
   FROM application_instances i JOIN clients c ON c.id=i.client_id WHERE (c.id=$1 OR c.debug_parent=$1)
   ORDER BY (i.revoked_at IS NULL) DESC,i.last_seen DESC LIMIT 600").bind(id).fetch_all(&s.pool).await?;
    Ok(Json(json!({"items":items})))
}
pub(super) async fn revoke(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let staff = s.verified_admin(&h).await?;
    let id = required(&v, "id", 96)?;
    let instance = Uuid::parse_str(field(&v, "instance_id")).map_err(|_| bad("无效的实例标识"))?;
    let mut tx = s.pool.begin().await?;
    s.lock_staff(&mut tx, &staff).await?;
    sqlx::query(
        "UPDATE application_instances i SET revoked_at=coalesce(revoked_at,now()) FROM clients c
      WHERE i.id=$1 AND i.client_id=c.id AND coalesce(c.debug_parent,c.id)=$2 RETURNING i.id",
    )
    .bind(instance)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.client.instance_revoked',$2,$3,$4)")
    .bind(staff.id).bind(id).bind(ip(&h)).bind(json!({"instance_id":instance})).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(ok())
}
#[derive(Deserialize)]
pub(super) struct Retirement {
    instance_id: Uuid,
}
pub(super) async fn retire(
    S(s): S<State>,
    h: HeaderMap,
    Form(f): Form<Retirement>,
) -> Result<Json<Value>> {
    let c = caller(&s, &h).await?;
    let key = proof::accept(&s, &h, "instances/retire").await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query(
        "UPDATE application_instances SET revoked_at=coalesce(revoked_at,now())
      WHERE client_id=$1 AND jkt=$2 AND id=$3 RETURNING id",
    )
    .bind(&c.id)
    .bind(key)
    .bind(f.instance_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO audit(action,target,detail) VALUES('application.instance_retired',$1,$2)",
    )
    .bind(&c.id)
    .bind(json!({"instance_id":f.instance_id}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}
