-- Before 0011 every application was internal. Older releases may not have
-- an app_type column yet. Do not reinterpret restricted clients as open.
SELECT EXISTS (
    SELECT FROM clients c
    WHERE COALESCE(to_jsonb(c)->>'app_type', 'internal') = 'internal'
        AND (c.policy <> 'open' OR EXISTS (SELECT FROM client_roles r WHERE r.client_id=c.id))
)
