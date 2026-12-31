SELECT src.id caller_id,p.id source_id,p.name source_name,t.id target_id,t.name target_name,d.id recipient_id,
   c.family,me.user_id,me.ref sid,me.sid session_key,least(c.expires_at,me.expires_at,d.debug_until,
     me.last_seen+CASE WHEN me.remembered THEN interval '7 days' ELSE interval '30 minutes' END) expires_at,
   (src.debug_parent IS NOT NULL) AS debug,
   CASE WHEN src.debug_parent IS NULL THEN p.source_verify_url ELSE p.debug_verify_url END AS verify_url,
   src.callbacks,p.manual_origins,t.min_protocol_version,t.protocol_version,
   ARRAY[p.security_version,src.security_version,t.security_version,d.security_version] epochs,
   coalesce(ds.session_id,'') session_id,coalesce(ds.generation,0) generation,
   l.id AS link_id,coalesce(l.generation,1) link_version,coalesce(l.blocked,false) blocked
FROM access_tokens c
JOIN live_clients src ON src.id=c.client_id
JOIN clients p ON p.id=coalesce(src.debug_parent,src.id)
JOIN clients t ON t.id=$2 AND t.debug_parent IS NULL AND t.enabled AND t.can_provide
JOIN clients d ON (d.id=t.id AND src.debug_parent IS NULL OR d.debug_parent=t.id AND src.debug_parent IS NOT NULL)
JOIN sessions me ON me.sid=c.sid
JOIN app_sessions a ON a.sid=c.sid AND a.client_id=src.id
JOIN users u ON u.id=me.user_id
JOIN grants g ON g.client_id=src.id AND g.user_id=u.id AND g.revoked_at IS NULL
LEFT JOIN delegation_sources ds ON ds.family=c.family
LEFT JOIN delegation_links l ON l.source_id=p.id AND l.target_id=t.id AND l.user_id=u.id AND l.debug=(src.debug_parent IS NOT NULL)
WHERE p.id<>t.id AND p.can_call AND p.app_type='internal' AND t.app_type='internal'
 AND d.enabled AND ds.ended_at IS NULL AND c.expires_at>now() AND me.expires_at>now()
 AND me.last_seen>now()-CASE WHEN me.remembered THEN interval '7 days' ELSE interval '30 minutes' END
 AND u.removed_at IS NULL AND u.deleting_at IS NULL AND (u.banned_until IS NULL OR u.banned_until<=now())
 AND (src.debug_parent IS NULL OR (p.debug_verify_url<>'' AND t.debug_api_url<>'' AND d.debug_until>now()))
