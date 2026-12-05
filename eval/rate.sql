WITH gaps AS (
  SELECT *, event_time - lag(event_time) OVER ordered AS gap
  FROM events WINDOW ordered AS (PARTITION BY actor ORDER BY event_time, event_id)
), sessions AS (
  SELECT *, sum(CASE WHEN gap IS NULL OR gap > {idle_ms} THEN 1 ELSE 0 END)
    OVER (PARTITION BY actor ORDER BY event_time, event_id ROWS UNBOUNDED PRECEDING) AS session_id
  FROM gaps
), rates AS (
  SELECT actor, session_id, count(*) OVER (PARTITION BY actor, session_id ORDER BY event_time
    RANGE BETWEEN {rate_window_ms} PRECEDING AND CURRENT ROW) AS calls FROM sessions
)
SELECT count(*) FROM (SELECT DISTINCT actor, session_id FROM rates WHERE calls >= {rate_count})
