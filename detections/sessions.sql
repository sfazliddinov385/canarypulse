WITH ordered AS (
  SELECT *, service || '/' || api AS operation,
    lag(event_time) OVER w AS previous_time, lag(denied) OVER w AS previous_denied, lag(novel) OVER w AS previous_novel,
    lag(service || '/' || api) OVER w AS previous_operation, lag(arg_hash) OVER w AS previous_args
  FROM events WINDOW w AS (PARTITION BY actor, role_arn ORDER BY event_time, event_id)
), grouped AS (
  SELECT *, event_time - previous_time AS gap,
    sum(CASE WHEN previous_time IS NULL OR event_time-previous_time > {idle_ms} THEN 1 ELSE 0 END)
      OVER (PARTITION BY actor,role_arn ORDER BY event_time,event_id ROWS UNBOUNDED PRECEDING) AS sid
  FROM ordered
), marked AS (
  SELECT *, CASE WHEN stage IN ('discovery','identity','enumeration') THEN stage END AS recon_stage
  FROM grouped
), features AS (
  SELECT actor,role_arn,sid, string_agg(event_id,',' ORDER BY event_id) AS evidence,
    min(event_time) AS first_event, count(DISTINCT nullif(source_ip,'')) AS source_ips,
    count(DISTINCT nullif(user_agent,'')) AS user_agents, count(*) AS events_n, count(DISTINCT service) AS services, count(DISTINCT operation) AS apis,
    count(DISTINCT CASE WHEN novel=1 THEN operation END) AS novel_apis,min(warm) AS warm,
    count_if(gap BETWEEN 0 AND CASE WHEN sensor='cloudtrail' THEN {cloud_fast_ms} ELSE {owned_fast_ms} END) AS fast,
    count_if(gap BETWEEN {pause_ms} AND {idle_ms}) AS pauses, max(event_time)-min(event_time) AS span_ms,
    count(DISTINCT recon_stage) AS recon_kinds,
    min(CASE WHEN recon_stage IS NOT NULL THEN event_time END) AS first_recon,
    max(CASE WHEN stage='write' THEN event_time END) AS last_write,
    sum(denied) AS denials, count_if(denied=1 AND novel=1) AS novel_denials,
    count_if(previous_denied=1 AND previous_novel=1 AND gap BETWEEN 1 AND {pivot_ms}
      AND (operation<>previous_operation OR arg_hash<>previous_args)) AS pivots,
    count(DISTINCT CASE WHEN new_network=1 AND network<>'' THEN network END) AS networks,
    max(CASE WHEN sensor='gateway' AND (new_model=1 OR bulk=1) THEN 1 ELSE 0 END) AS gateway_hit,
    count_if(sensitive=1 AND novel=1) AS sensitive_new,
    count(DISTINCT CASE WHEN novel=1 AND new_network=1 THEN operation END) AS far_apis,
    count_if(sensitive=1 AND novel=1 AND new_network=1) AS far_sensitive,
    max(CASE WHEN sensor='gateway' AND (new_model=1 OR bulk=1) AND new_network=1 THEN 1 ELSE 0 END) AS far_gateway,
    max(CASE WHEN regexp_matches(lower(subject_name||' '||user_agent),'{label_pattern}')
      THEN 1 ELSE 0 END) AS fingerprint, max(canary) AS trip,
    max(change_window) AS change_window, min(change_window) AS change_all,
    max(paced_role) AS paced_role
  FROM marked GROUP BY actor,role_arn,sid
), signals AS (
  SELECT *, CAST(warm=1 AND services>={novel_services} AND novel_apis>={novel_min} AND novel_apis>={novel_ratio}*apis AS INT) AS fanout,
    CAST(novel_denials>={min_denied} AND apis>={pivot_apis} AND pivots>={pivot_ratio}*novel_denials AS INT) AS pivot_hit,
    CAST(paced_role=0 AND events_n>={min_events} AND recon_kinds>={min_recon_kinds} AND coalesce(last_write>first_recon,false) AND pauses>0 AND fast>={fast_ratio}*(events_n-1)
      AND span_ms<={max_span_ms} AS INT) AS cadence,
    CAST(warm=1 AND networks>={min_networks} AS INT) AS pooled,
    CAST(warm=1 AND gateway_hit=1 AS INT) AS model_hit,
    CAST(warm=1 AND sensitive_new>={min_sensitive} AS INT) AS sensitive_hit,
    CAST(warm=1 AND networks>={min_networks} AND (far_apis>={novel_min} OR far_sensitive>={min_sensitive} OR far_gateway=1 OR fingerprint=1) AS INT) AS linked
  FROM features
)
