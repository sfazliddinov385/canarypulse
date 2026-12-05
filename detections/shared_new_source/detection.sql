WITH hits AS (
  SELECT *, event_time // {day_ms} AS day FROM events WHERE warm=1 AND new_network=1 AND network<>''
)
SELECT network AS actor, string_agg(event_id,',' ORDER BY event_id) AS evidence
FROM hits GROUP BY network, day HAVING count(DISTINCT role_arn)>={campaign_roles}
