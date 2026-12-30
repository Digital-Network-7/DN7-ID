-- The caller's credentials and the admission decision use one database snapshot.
-- The outer row survives a missing, expired or unrelated access token.
SELECT c.secret_hash, c.previous_hash, c.previous_until, c.policy, permitted.*
FROM clients AS c
LEFT JOIN LATERAL (
    SELECT se.sid, se.ref AS reference, CASE WHEN c.app_type='internal' THEN se.user_id::text
                ELSE pair.subject::text END AS subject, t.expires_at AS expires,
           membership.required, membership.matched,
           ARRAY(
               SELECT x FROM unnest(t.scopes) AS x
               WHERE c.app_type='internal' OR x='openid' OR x=ANY(g.approved)
           ) AS scopes
    FROM access_tokens AS t
    JOIN sessions AS se ON se.sid = t.sid
    JOIN users AS u ON u.id = se.user_id
    JOIN grants AS g ON g.user_id = u.id AND g.client_id = t.client_id
    LEFT JOIN pairwise_subjects AS pair ON pair.user_id=u.id AND pair.sector=c.sector
    CROSS JOIN LATERAL (
        SELECT count(*) AS required, count(m.user_id) AS matched
        FROM client_roles AS r
        LEFT JOIN memberships AS m
          ON m.user_id = u.id AND m.role_id = r.role_id
         AND (m.expires_at IS NULL OR m.expires_at > now())
        WHERE r.client_id = c.id
    ) AS membership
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
