//! A decision belongs to a user and a client, a subject belongs to a user
//! and a sector. Revocation invalidates pending codes but preserves identity.
use super::*;

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

#[derive(Default, FromRow)]
pub(super) struct Grant {
    pub approved: Vec<String>,
    pub revision: i64,
    decided: Vec<String>,
    active: bool,
}
impl Grant {
    pub async fn read(s: &State, c: &Client, uid: i64) -> Result<Self> {
        Ok(sqlx::query_as(
            "SELECT approved,decided,revoked_at IS NULL AS active,revision
            FROM grants WHERE user_id=$1 AND client_id=$2",
        )
        .bind(uid)
        .bind(&c.id)
        .fetch_optional(&s.pool)
        .await?
        .unwrap_or_default())
    }
    pub fn needed(&self, c: &Client, requested: &[String], review: bool) -> Vec<String> {
        requested
            .iter()
            .filter(|k| match c.app_type {
                AppType::Internal => optional_scope(k) && !self.approved.contains(k),
                AppType::Authorized => {
                    k.as_str() != "openid"
                        && (review
                            || !self.active
                            || !self.decided.contains(k)
                            || c.required_scopes.contains(k) && !self.approved.contains(k))
                }
            })
            .cloned()
            .collect()
    }
    pub fn ask(&self, c: &Client, needs: &[String], review: bool) -> bool {
        c.app_type == AppType::Authorized && (!self.active || !needs.is_empty() || review)
    }
    // Merge a partial decision without touching any unrequested permissions.
    pub async fn record(
        &self,
        tx: &mut Tx<'_>,
        c: &Client,
        uid: i64,
        needs: &[String],
        selected: &[String],
    ) -> Result<(Vec<String>, i64)> {
        let stale = || conflict("关联权限已变更，请重新发起登录");
        let internal = c.app_type == AppType::Internal;
        if self.active && needs.is_empty() {
            return sqlx::query_as(
                "SELECT approved,revision FROM grants WHERE user_id=$1 AND client_id=$2
                AND revoked_at IS NULL AND ($3 OR revision=$4) FOR SHARE",
            )
            .bind(uid)
            .bind(&c.id)
            .bind(internal)
            .bind(self.revision)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(stale);
        }
        let decision=sqlx::query_as::<_,(Vec<String>,i64)>("INSERT INTO grants(client_id,user_id,approved,decided)
          VALUES($1,$2,$3,$4) ON CONFLICT(client_id,user_id) DO UPDATE SET
          approved=ARRAY(SELECT unnest(grants.approved) EXCEPT SELECT unnest(EXCLUDED.decided)) || EXCLUDED.approved,
          decided=ARRAY(SELECT DISTINCT unnest(grants.decided||EXCLUDED.decided)),
          since=CASE WHEN grants.revoked_at IS NULL THEN grants.since ELSE now() END,
          changed_at=now(), revoked_at=NULL, revision=grants.revision+1
          WHERE $5 OR grants.revision=$6 RETURNING approved,revision")
          .bind(&c.id).bind(uid).bind(selected).bind(needs).bind(internal).bind(self.revision)
          .fetch_optional(&mut **tx).await?.ok_or_else(stale)?;
        // A later approval cannot restore access to an older token.
        let removed: Vec<_> = needs
            .iter()
            .filter(|k| self.approved.contains(k) && !selected.contains(k))
            .cloned()
            .collect();
        if !removed.is_empty() {
            sqlx::query(
                "UPDATE access_tokens t SET scopes=ARRAY(
                SELECT x FROM unnest(t.scopes) AS x WHERE NOT x=ANY($3::text[]))
                FROM sessions se WHERE t.sid=se.sid AND t.client_id=$1
                AND se.user_id=$2 AND t.scopes && $3",
            )
            .bind(&c.id)
            .bind(uid)
            .bind(&removed)
            .execute(&mut **tx)
            .await?;
        }
        Ok(decision)
    }
}

pub(super) async fn subject(tx: &mut Tx<'_>, c: &Client, uid: i64) -> Result<String> {
    if c.app_type == AppType::Internal {
        return Ok(uid.to_string());
    }
    let sector = c.sector.as_deref().ok_or_else(busy)?;
    let value = sqlx::query_scalar::<_, Uuid>(
        "WITH existing AS (
           SELECT subject FROM pairwise_subjects WHERE user_id=$1 AND sector=$2
         ), added AS (
           INSERT INTO pairwise_subjects(user_id,sector)
           SELECT $1,$2 WHERE NOT EXISTS (SELECT FROM existing)
           ON CONFLICT (user_id,sector) DO NOTHING RETURNING subject
         ) SELECT subject FROM existing UNION ALL SELECT subject FROM added",
    )
    .bind(uid)
    .bind(sector)
    .fetch_optional(&mut **tx)
    .await?;
    // Two clients in the same sector can both see an empty first snapshot.
    let value = match value {
        Some(value) => value,
        None => {
            sqlx::query_scalar(
                "SELECT subject FROM pairwise_subjects WHERE user_id=$1 AND sector=$2",
            )
            .bind(uid)
            .bind(sector)
            .fetch_one(&mut **tx)
            .await?
        }
    };
    Ok(value.to_string())
}
