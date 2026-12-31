//! Expiring, bounded slots for rolling windows. Claim before work so that
//! concurrent checks cannot all observe the same final slot. Reusing a mail
//! event id does not spend a second recipient slot on delivery retries.
use crate::*;
use chrono::Utc;

pub(crate) async fn reserve(
    s: &State,
    key: &str,
    member: &str,
    seconds: i64,
    cap: i64,
) -> Result<bool> {
    let now = Utc::now().timestamp();
    let mut db = s.redis.clone();
    let (new, total): (bool, i64) = redis::pipe()
        .atomic()
        .cmd("ZREMRANGEBYSCORE")
        .arg(key)
        .arg("-inf")
        .arg(now)
        .ignore()
        .cmd("ZADD")
        .arg(key)
        .arg("NX")
        .arg(now + seconds)
        .arg(member)
        .cmd("ZCARD")
        .arg(key)
        .cmd("EXPIRE")
        .arg(key)
        .arg(seconds + 60)
        .arg("GT")
        .ignore()
        .cmd("EXPIRE")
        .arg(key)
        .arg(seconds + 60)
        .arg("NX")
        .ignore()
        .query_async(&mut db)
        .await?;
    if !new || total <= cap {
        return Ok(true);
    }
    db.zrem::<_, _, ()>(key, member).await?;
    Ok(false)
}

#[derive(Clone, Copy)]
pub(crate) enum Check {
    Secondary,
    Sensitive,
}
pub(crate) struct Attempt {
    user: i64,
    key: String,
    member: String,
}
impl Attempt {
    pub(crate) async fn start(s: &State, user: i64, check: Check) -> Result<Self> {
        let kind = match check {
            Check::Secondary => "fail-day-second",
            Check::Sensitive => "fail-day-sensitive",
        };
        let key = s.key(kind, &user.to_string());
        let member = Uuid::new_v4().to_string();
        // Disconnected or interrupted work only occupies a short lease.
        if !reserve(s, &key, &member, 120, 20).await? {
            return Err(slow());
        }
        Ok(Self { user, key, member })
    }
    pub(crate) async fn finish(
        self,
        s: &State,
        h: &HeaderMap,
        factor: &'static str,
        result: Result<()>,
    ) -> Result<()> {
        if !matches!(&result, Err(e) if e.0==StatusCode::UNAUTHORIZED && e.1=="invalid_credentials")
        {
            s.redis
                .clone()
                .zrem::<_, _, ()>(&self.key, &self.member)
                .await?;
            return result;
        }
        let _: () = redis::pipe()
            .atomic()
            .cmd("ZADD")
            .arg(&self.key)
            .arg(Utc::now().timestamp() + 86400)
            .arg(self.member)
            .ignore()
            .cmd("EXPIRE")
            .arg(&self.key)
            .arg(86500)
            .ignore()
            .query_async(&mut s.redis.clone())
            .await?;
        // A single SQL statement records every failed check, but sends at
        // most one alert per ten minutes. Never log a ticket or credential.
        sqlx::query("WITH failure AS (
          INSERT INTO audit(user_id,action,ip,detail) VALUES($1,'security.verification_failed',$2,$3)
          RETURNING user_id,action
        ), due AS (
          INSERT INTO failed_login_notices(user_id,kind,retry_at)
          SELECT f.user_id,f.action,now()+interval '10 minutes' FROM failure f JOIN users u ON u.id=f.user_id
          WHERE u.email IS NOT NULL
          ON CONFLICT(user_id,kind) DO UPDATE SET retry_at=EXCLUDED.retry_at
          WHERE failed_login_notices.retry_at<=now()
          RETURNING user_id,kind
        ) INSERT INTO outbox(kind,user_id,payload,language)
          SELECT 'notice',d.user_id,d.kind,coalesce(u.last_language,$4) FROM due d JOIN users u ON u.id=d.user_id")
          .bind(self.user).bind(ip(h)).bind(json!({"factor":factor})).bind(locale::language(h))
          .execute(&s.pool).await?;
        result
    }
}
