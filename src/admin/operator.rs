//! Least-privilege projections. Filter before ordering, searching and counting.
//! Each built-in role is protected, including the system role mirrored by users.system_admin.
use super::*;

pub(super) async fn overview(s: &State, zone: &str) -> Result<Json<Value>> {
    // Materialize the small protected set once rather than calling a function per audit entry.
    let data=sqlx::query_scalar::<_,Value>(
       "WITH protected AS MATERIALIZED (
          SELECT m.user_id FROM memberships m JOIN roles r ON r.id=m.role_id
          WHERE r.builtin AND (m.expires_at IS NULL OR m.expires_at>now())
        ), days AS (
          SELECT d,d::timestamp AT TIME ZONE $1 AS first_at,(d+1)::timestamp AT TIME ZONE $1 AS last_at
          FROM (SELECT (now() AT TIME ZONE $1)::date-i AS d FROM generate_series(0,13) i) t
        ), series AS MATERIALIZED (
          SELECT d,
            (SELECT count(*) FROM audit a JOIN users u ON u.id=a.user_id
             WHERE a.action='login' AND a.at>=first_at AND a.at<last_at AND u.removed_at IS NULL
               AND a.user_id NOT IN (SELECT user_id FROM protected)) AS count,
            (SELECT count(*) FROM users u WHERE u.created_at>=first_at AND u.created_at<last_at
             AND u.removed_at IS NULL AND u.id NOT IN (SELECT user_id FROM protected)) AS registered
          FROM days
        )
        SELECT jsonb_build_object(
         'users',count(*),'banned',count(*) FILTER (WHERE banned_until>now()),
         'today',(SELECT registered FROM series ORDER BY d DESC LIMIT 1),
         'active',(SELECT count(*) FROM (
            SELECT a.user_id FROM audit a WHERE a.action='login' AND a.at >= (SELECT max(first_at) FROM days)
            UNION SELECT se.user_id FROM sessions se WHERE se.last_seen >= (SELECT max(first_at) FROM days)
          ) activity JOIN users u ON u.id=activity.user_id WHERE u.removed_at IS NULL
            AND u.id NOT IN (SELECT user_id FROM protected)),
         'pending',(SELECT count(*) FROM appeals a JOIN users u ON u.id=a.user_id
                    WHERE a.state IN ('pending','disputed') AND u.removed_at IS NULL
                    AND u.id NOT IN (SELECT user_id FROM protected)),
         'trend',(SELECT jsonb_agg(jsonb_build_object('date',d,'day',to_char(d,'MM/DD'),
              'count',count,'registered',registered) ORDER BY d) FROM series),
         'recent',(SELECT coalesce(jsonb_agg(to_jsonb(r)),'[]') FROM (
              SELECT a.id,a.action,a.user_id,a.at FROM audit a JOIN users u ON u.id=a.user_id
              WHERE (a.action LIKE 'security.%' OR a.action='login.failed' OR a.action LIKE 'account.%'
                   OR a.action LIKE 'password.%') AND u.removed_at IS NULL
                   AND u.id NOT IN (SELECT user_id FROM protected)
              ORDER BY a.at DESC,a.id DESC LIMIT 1) r))
        FROM users WHERE removed_at IS NULL AND id NOT IN (SELECT user_id FROM protected)")
       .bind(zone).fetch_one(&s.pool).await?;
    Ok(Json(data))
}

fn masked_ip(value: &str) -> Value {
    use std::net::IpAddr;
    match value.parse::<IpAddr>().map(|addr| addr.to_canonical()) {
        Ok(IpAddr::V4(ip)) => {
            let [a, b, _, _] = ip.octets();
            json!(format!("{a}.{b}.*.*"))
        }
        Ok(IpAddr::V6(ip)) => {
            let [a, b, c, ..] = ip.segments();
            json!(format!("{a:x}:{b:x}:{c:x}:*"))
        }
        Err(_) => Value::Null,
    }
}

pub(super) async fn audit(s: &State, who: i64, p: List) -> Result<Json<Value>> {
    if !matches!(p.view.as_str(), "admin" | "security" | "auth") {
        return Err(denied());
    }
    let batch = p.scroll::<pagination::NumberKey>(s, who, "operator.audit")?;
    let (at, id) = batch.after.unzip();
    // Only the operator's own user actions can expose a target ID. Never
    // search raw app IDs, appeal identifiers or other restricted details.
    let rows=sqlx::query_as::<_,(Value,pagination::NumberKey,Option<String>)>(
        "WITH visible AS (
           SELECT a.id,a.user_id,a.action,a.at,a.ip,
             CASE WHEN a.action LIKE 'admin.user.%' OR a.action='admin.reset' THEN a.target END AS subject,
             CASE WHEN a.action LIKE 'admin.%' THEN jsonb_strip_nulls(jsonb_build_object('reason',a.detail->>'reason'))
               WHEN a.action='login' THEN jsonb_strip_nulls(jsonb_build_object('os',a.detail->>'os','browser',a.detail->>'browser'))
               ELSE '{}'::jsonb END AS details
           FROM audit a JOIN users u ON u.id=a.user_id AND u.removed_at IS NULL
           WHERE CASE WHEN $1='admin' THEN a.user_id=$8 AND a.action IN (
             'admin.user.exit','admin.user.reset_nickname','admin.user.reset_avatar','admin.user.ban',
             'admin.user.unban','admin.reset','admin.risk.release','admin.appeal.view',
             'admin.appeal.unlock','admin.appeal.decide')
             ELSE NOT dn7_protected(a.user_id) AND CASE WHEN $1='auth' THEN
                a.action IN ('login','login.failed','register','authorization','authorization.denied','authorization.switch','grant.revoked')
               ELSE a.action LIKE 'security.%' OR a.action='login.failed' OR a.action LIKE 'account.%' OR a.action LIKE 'password.%'
             END END
           AND ($6::timestamptz IS NULL OR (a.at,a.id) < ($6,$7))
         )
         SELECT jsonb_build_object('id',id,'user_id',user_id,'action',action,'target',subject,'at',at,'detail',details),
                (at,id),ip FROM visible
         WHERE ($2='' OR strpos(action,$2)>0 OR user_id=$3 OR subject=$2)
           AND (subject IS NULL OR NOT EXISTS(SELECT FROM memberships m JOIN roles r ON m.role_id=r.id
                WHERE r.builtin AND (m.expires_at IS NULL OR m.expires_at>now()) AND m.user_id::text=subject))
         ORDER BY at DESC,id DESC LIMIT $5 OFFSET $4")
        .bind(&p.view).bind(&p.q).bind(p.q.parse::<i64>().unwrap_or(-1)).bind(batch.offset()).bind(batch.limit())
        .bind(at).bind(id).bind(who).fetch_all(&s.pool).await?;
    batch.response(
        rows.into_iter()
            .map(|(mut row, key, ip)| {
                row["ip"] = ip.as_deref().map(masked_ip).unwrap_or(Value::Null);
                (row, key)
            })
            .collect(),
    )
}
