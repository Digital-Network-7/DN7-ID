-- The caller's credentials and the admission decision use one database snapshot.
-- The outer row survives a missing, expired or unrelated access token.
SELECT c.secret_hash, c.previous_hash, c.previous_until, c.policy, permitted.*
FROM live_clients AS c
LEFT JOIN LATERAL (
    SELECT se.sid, se.ref AS reference, CASE WHEN c.app_type='internal' THEN se.user_id::text
                ELSE pair.subject::text END AS subject, t.expires_at AS expires,
           u.owner, coalesce(membership.required,0) AS required, coalesce(membership.matched,0) AS matched,
           CASE WHEN c.app_type='internal' THEN dn7_effective_groups(u.id) END AS groups,
           CASE WHEN c.app_type='internal' THEN (SELECT id::text FROM roles WHERE builtin) END AS admin_id,
           ARRAY(
               SELECT x FROM unnest(t.scopes) AS x
               WHERE c.app_type='internal' OR x='openid' OR x=ANY(g.approved)
           ) AS scopes
    FROM access_tokens AS t
    JOIN sessions AS se ON se.sid = t.sid
    JOIN users AS u ON u.id = se.user_id
    JOIN grants AS g ON g.user_id = u.id AND g.client_id = t.client_id
    LEFT JOIN pairwise_subjects AS pair ON pair.user_id=u.id AND pair.sector=c.sector
    LEFT JOIN LATERAL dn7_admission_counts(c.id, u.id) AS membership ON c.app_type='authorized'
    WHERE t.digest = $1 AND t.client_id = c.id AND t.expires_at > now()
      AND g.revoked_at IS NULL AND c.required_scopes <@ g.approved AND c.required_scopes <@ t.scopes
      AND (c.app_type='internal' OR pair.subject IS NOT NULL)
      AND (NOT 'email'=ANY(c.required_scopes) OR u.email IS NOT NULL)
      AND se.expires_at > now()
      AND se.last_seen > now() - CASE WHEN se.remembered
                                      THEN interval '7 days'
                                      ELSE interval '30 minutes' END
      AND u.removed_at IS NULL AND u.deleting_at IS NULL
      AND (u.banned_until IS NULL OR u.banned_until <= now())
) AS permitted ON true
WHERE c.id = $2 AND c.enabled AND c.app_type=$3
