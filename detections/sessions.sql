WITH ordered AS (
  SELECT *, service || '/' || api AS operation,
    lag(event_time) OVER w AS previous_time, lag(denied) OVER w AS previous_denied,
    lag(service || '/' || api) OVER w AS previous_operation, lag(arg_hash) OVER w AS previous_args
  FROM events WINDOW w AS (PARTITION BY actor, role_arn ORDER BY event_time, event_id)
), grouped AS (
  SELECT *, event_time - previous_time AS gap,
    sum(CASE WHEN previous_time IS NULL OR event_time-previous_time > {idle_ms} THEN 1 ELSE 0 END)
      OVER (PARTITION BY actor,role_arn ORDER BY event_time,event_id ROWS UNBOUNDED PRECEDING) AS sid
  FROM ordered
), discovery AS (
  SELECT *,min(CASE WHEN stage='discovery' THEN event_time END) OVER w AS dtime
  FROM grouped WINDOW w AS (PARTITION BY actor,role_arn,sid ORDER BY event_time,event_id ROWS UNBOUNDED PRECEDING)
), identity_stage AS (
  SELECT *,min(CASE WHEN stage='identity' AND event_time>dtime THEN event_time END) OVER w AS itime
  FROM discovery WINDOW w AS (PARTITION BY actor,role_arn,sid ORDER BY event_time,event_id ROWS UNBOUNDED PRECEDING)
), enumeration AS (
  SELECT *,min(CASE WHEN stage='enumeration' AND event_time>itime THEN event_time END) OVER w AS etime
  FROM identity_stage WINDOW w AS (PARTITION BY actor,role_arn,sid ORDER BY event_time,event_id ROWS UNBOUNDED PRECEDING)
), features AS (
  SELECT actor,role_arn,sid, string_agg(event_id,',' ORDER BY event_id) AS evidence,
    min(event_time) AS first_event, count(DISTINCT nullif(source_ip,'')) AS source_ips,
    count(DISTINCT nullif(user_agent,'')) AS user_agents, count(*) AS events_n, count(DISTINCT service) AS services, count(DISTINCT operation) AS apis,
    count(DISTINCT CASE WHEN novel=1 THEN operation END) AS novel_apis,min(warm) AS warm,
    count_if(gap BETWEEN 0 AND CASE WHEN sensor='cloudtrail' THEN {cloud_fast_ms} ELSE {owned_fast_ms} END) AS fast,
    count_if(gap BETWEEN {pause_ms} AND {idle_ms}) AS pauses, max(event_time)-min(event_time) AS span_ms,
    max(CASE WHEN stage='write' AND event_time>etime THEN 1 ELSE 0 END) AS sequence_seen,
    sum(denied) AS denials,
    count_if(previous_denied=1 AND gap BETWEEN 1 AND {pivot_ms}
      AND (operation<>previous_operation OR arg_hash<>previous_args)) AS pivots,
    count(DISTINCT CASE WHEN new_network=1 AND network<>'' THEN network END) AS networks,
    max(CASE WHEN sensor='gateway' AND (new_model=1 OR bulk=1) THEN 1 ELSE 0 END) AS gateway_hit,
    max(CASE WHEN regexp_matches(lower(subject_name||' '||user_agent),'{label_pattern}')
      THEN 1 ELSE 0 END) AS fingerprint, max(canary) AS trip,
    max(change_window) AS change_window
  FROM enumeration GROUP BY actor,role_arn,sid
), signals AS (
  SELECT *, CAST(warm=1 AND services>={novel_services} AND novel_apis>={novel_ratio}*apis AS INT) AS fanout,
    CAST(denials>={min_denied} AND apis>={pivot_apis} AND pivots>={pivot_ratio}*denials AS INT) AS pivot_hit,
    CAST(events_n>={min_events} AND sequence_seen=1 AND pauses>0 AND fast>={fast_ratio}*(events_n-1)
      AND span_ms<={max_span_ms} AS INT) AS cadence,
    CAST(warm=1 AND networks>={min_networks} AND gateway_hit=1 AS INT) AS pooled
  FROM features
)
