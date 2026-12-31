-- Review old identities before 0029. Pass the approved ID-to-key mapping to migrate.
SELECT id,product,name,home,app_type, count(*) OVER (PARTITION BY lower(btrim(name))) AS same_name
FROM clients WHERE debug_parent IS NULL ORDER BY lower(btrim(name)),id;
