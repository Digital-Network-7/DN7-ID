use super::*;

pub(super) async fn list(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object(
        'id',l.id,'source',p.name,'source_id',p.id,'target',t.name,'target_id',t.id,
        'debug',l.debug,'blocked',l.blocked,'changed_at',l.changed_at)
        FROM delegation_links l JOIN clients p ON p.id=l.source_id JOIN clients t ON t.id=l.target_id
        WHERE l.user_id=$1 ORDER BY l.changed_at DESC,l.id")
        .bind(me.id).fetch_all(&s.pool).await?;
    Ok(Json(json!({"items":items})))
}
#[derive(Deserialize)]
pub(super) struct Block {
    id: Uuid,
}
pub(super) async fn block(
    S(s): S<State>,
    h: HeaderMap,
    Json(q): Json<Block>,
) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let mut tx = s.pool.begin().await?;
    let updated=sqlx::query("UPDATE delegation_links SET blocked=true,changed_at=now(),generation=generation+1 WHERE id=$1 AND user_id=$2")
        .bind(q.id).bind(me.id).execute(&mut *tx).await?;
    if updated.rows_affected() != 1 {
        return Err(denied());
    }
    sqlx::query("DELETE FROM delegations WHERE link=$1")
        .bind(q.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip) VALUES($1,'delegation.revoked',$2,$3)",
    )
    .bind(me.id)
    .bind(q.id.to_string())
    .bind(ip(&h))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}
#[derive(Deserialize)]
pub(super) struct Consent {
    request: String,
    #[serde(default)]
    confirm: bool,
}
async fn review(s: &State, h: &HeaderMap, q: &Consent) -> Result<(Permit, Live)> {
    let me = s.viewer(h).await?;
    let permit = read(s, CONFIRM, &q.request).await?;
    if permit.user != me.id || permit.sid != me.current {
        return Err(denied());
    }
    let info = permit.live(s, true).await?;
    Ok((permit, info))
}
pub(super) async fn preview(
    S(s): S<State>,
    h: HeaderMap,
    Query(q): Query<Consent>,
) -> Result<Json<Value>> {
    let (permit, info) = review(&s, &h, &q).await?;
    Ok(Json(
        json!({"source":info.source_name,"target":info.target_name,"origin":permit.origin,"debug":info.debug}),
    ))
}
pub(super) async fn confirm(
    S(s): S<State>,
    h: HeaderMap,
    Json(q): Json<Consent>,
) -> Result<Json<Value>> {
    let (permit, info) = review(&s, &h, &q).await?;
    if q.confirm && !info.verify(&s).await? {
        return Err(expired());
    }
    s.take(CONFIRM, &q.request).await?;
    if q.confirm {
        let mut tx = s.pool.begin().await?;
        let current = sqlx::query_as::<_, Live>(&format!(
            "{LIVE} AND c.family=$1 AND ds.family IS NOT NULL FOR SHARE OF c,p,t,d"
        ))
        .bind(info.family)
        .bind(&info.target_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(expired)?;
        if current.epochs != permit.epochs {
            return Err(expired());
        }
        let link:Uuid=sqlx::query_scalar("UPDATE delegation_links SET blocked=false,generation=generation+1,changed_at=now()
         WHERE user_id=$1 AND source_id=$2 AND target_id=$3 AND debug=$4 AND blocked AND generation=$5 RETURNING id")
            .bind(info.user_id).bind(&info.source_id).bind(&info.target_id).bind(info.debug).bind(info.link_version)
            .fetch_optional(&mut *tx).await?.ok_or_else(expired)?;
        sqlx::query(
            "INSERT INTO audit(user_id,action,target,ip) VALUES($1,'delegation.authorized',$2,$3)",
        )
        .bind(info.user_id)
        .bind(link.to_string())
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    Ok(Json(json!({"confirmed":q.confirm,"origin":permit.origin})))
}
