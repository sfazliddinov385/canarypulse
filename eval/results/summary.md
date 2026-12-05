# Held-out operating results

Recall counts injected incidents, each once. False pages per day apply the declared daily session mix in eval/benign/archetypes.py to each job type's measured page rate.

| Rule | Machine-pace incidents found (95% Wilson interval) | Slow incidents found | All incidents found | False pages/day |
| --- | --- | --- | --- | ---: |
| Combined | 210/240 (87.5%, 82.7%–91.1%) | 206/241 (85.5%, 80.5%–89.4%) | 522/600 (87.0%, 84.1%–89.5%) | 0.64 |
| Rate only (tuned) | 190/240 (79.2%, 73.6%–83.8%) | 26/241 (10.8%, 7.5%–15.3%) | 222/600 (37.0%, 33.2%–40.9%) | 85.23 |
| Rate only (55/min reference) | 13/240 (5.4%, 3.2%–9.0%) | 3/241 (1.2%, 0.4%–3.6%) | 16/600 (2.7%, 1.6%–4.3%) | 59.34 |

## Recall by pace

| Gap between actions | Incidents found |
| --- | --- |
| MadPot profile | 58/60 (96.7%, 88.6%–99.1%) |
| 0.1 s | 53/60 (88.3%, 77.8%–94.2%) |
| 0.5 s | 52/61 (85.2%, 74.3%–92.0%) |
| 2 s | 47/59 (79.7%, 67.7%–88.0%) |
| 5 s | 55/60 (91.7%, 81.9%–96.4%) |
| 15 s | 51/59 (86.4%, 75.5%–93.0%) |
| 60 s | 49/60 (81.7%, 70.1%–89.4%) |
| 180 s | 54/60 (90.0%, 79.9%–95.3%) |
| 600 s | 52/60 (86.7%, 75.8%–93.1%) |
| 3600 s | 51/61 (83.6%, 72.4%–90.8%) |

## Recall by entry and by visible giveaways

| Slice | Incidents found |
| --- | --- |
| Entry: ci_role | 179/200 (89.5%, 84.5%–93.0%) |
| Entry: developer | 185/200 (92.5%, 88.0%–95.4%) |
| Entry: gateway | 158/200 (79.0%, 72.8%–84.1%) |
| No self-label and no bait touched | 298/362 (82.3%, 78.1%–85.9%) |
| Machine pace, no self-label, no bait touched | 120/146 (82.2%, 75.2%–87.5%) |
| Retries after a denial: False | 82/98 (83.7%, 75.1%–89.7%) |
| Retries after a denial: True | 440/502 (87.6%, 84.5%–90.2%) |
| Runs from inside the victim's own network: False | 396/442 (89.6%, 86.4%–92.1%) |
| Runs from inside the victim's own network: True | 126/158 (79.7%, 72.8%–85.3%) |
| Stolen key is a long-lived key its owner also uses: False | 179/200 (89.5%, 84.5%–93.0%) |
| Stolen key is a long-lived key its owner also uses: True | 343/400 (85.8%, 82.0%–88.8%) |
| Medium pace (5 to 15 s) | 106/119 (89.1%, 82.2%–93.5%) |
| Slow pace (60 s or more) | 206/241 (85.5%, 80.5%–89.4%) |

195 of 600 incidents carried a self-label and 71 touched registered bait.

## Removing one signal

| Removed signal | Incidents found | Lost |
| --- | ---: | ---: |
| canary_tripwire | 510 | 12 |
| novel_service_fanout | 462 | 60 |
| error_pivot_cadence | 517 | 5 |
| machine_cadence_session | 521 | 1 |
| pooled_key_egress_abuse | 395 | 127 |
| self_label_fingerprint | 507 | 15 |
| unfamiliar_model_use | 421 | 101 |
| sensitive_first_use | 451 | 71 |
| the daily view | 455 | 67 |

## Legitimate jobs that paged

| Job type | Sessions/day in the mix | Paged | Lower-severity lead only | Rate rule (tuned) |
| --- | ---: | ---: | ---: | ---: |
| terraform | 8 | 0/1500 | 0/1500 | 1500/1500 |
| ci_oidc | 30 | 0/1500 | 0/1500 | 1500/1500 |
| controller | 24 | 0/1500 | 0/1500 | 1500/1500 |
| posture_scanner | 1 | 3/1500 | 0/1500 | 1500/1500 |
| new_pipeline | 0.2 | 0/1500 | 0/1500 | 1500/1500 |
| terraform_new_module | 0.5 | 12/1500 | 44/1500 | 1500/1500 |
| debug_permissions | 3 | 108/817 | 0/817 | 28/817 |
| sdk_retry | 1 | 0/1500 | 0/1500 | 1500/1500 |
| incident_responder | 0.1 | 89/1500 | 0/1500 | 272/1500 |
| region_failover | 0.05 | 3/1500 | 0/1500 | 1500/1500 |
| developer | 20 | 27/6125 | 0/6125 | 56/6125 |
| gateway_tenant | 20 | 18/5935 | 0/5935 | 5899/5935 |
| feature_rollout | 0.3 | 397/1500 | 0/1500 | 1500/1500 |

## Individual detectors

| Detector | Incidents with the signal | False signals/day |
| --- | --- | ---: |
| canary_tripwire | 71/600 (11.8%, 9.5%–14.7%) | 0.00 |
| novel_service_fanout | 257/600 (42.8%, 38.9%–46.8%) | 0.16 |
| error_pivot_cadence | 100/600 (16.7%, 13.9%–19.9%) | 0.65 |
| machine_cadence_session | 64/600 (10.7%, 8.4%–13.4%) | 0.45 |
| pooled_key_egress_abuse | 339/600 (56.5%, 52.5%–60.4%) | 1.26 |
| self_label_fingerprint | 142/600 (23.7%, 20.4%–27.2%) | 0.02 |
| unfamiliar_model_use | 165/600 (27.5%, 24.1%–31.2%) | 2.32 |
| sensitive_first_use | 354/600 (59.0%, 55.0%–62.9%) | 1.82 |

A single signal is a hunting lead. Only a registered canary or two agreeing signals page.

## Detection and response

Time from the intruder's first action to the first page, for incidents that were found. The daily view is re-run once an hour.

| Pace | Incidents found | Median | 90th percentile |
| --- | ---: | ---: | ---: |
| machine pace | 210 | 4 min | 6 min |
| medium pace | 106 | 5 min | 10 min |
| slow pace | 206 | 49 min | 512 min |

Per sensor and per credential session:

| Sensor | Detected sessions | Median detection | P95 detection |
| --- | ---: | ---: | ---: |
| cloudtrail | 1645 | 5597.0 s | 32174.0 s |
| decoy | 71 | 0.398 s | 0.887 s |
| gateway | 540 | 9.3225 s | 22109.535 s |

| Incident outcome | Incidents | Median actions before containment or censoring |
| --- | ---: | ---: |
| modeled_owner_approval | 522 | 31 |
| undetected | 78 | 50.5 |

An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.
