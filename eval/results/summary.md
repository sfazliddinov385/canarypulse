# Held-out operating results

Recall counts injected incidents, each once. False pages per day apply the declared daily session mix in eval/benign/archetypes.py to each job type's measured page rate.

| Rule | Machine-pace incidents found (95% Wilson interval) | All incidents found | False pages/day | CloudTrail median | Gateway median | Decoy median |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Combined | 206/238 (86.6%, 81.6%–90.3%) | 518/600 (86.3%, 83.4%–88.9%) | 0.68 | 412 s | 1 s | 0 s |
| Rate only (tuned) | 181/238 (76.1%, 70.2%–81.0%) | 181/600 (30.2%, 26.6%–34.0%) | 85.19 | 341 s | 29 s | — |
| Rate only (55/min reference) | 11/238 (4.6%, 2.6%–8.1%) | 11/600 (1.8%, 1.0%–3.3%) | 60.03 | 470 s | 46 s | — |

## Recall by pace

| Gap between actions | Incidents found |
| --- | --- |
| MadPot profile | 54/60 (90.0%, 79.9%–95.3%) |
| 0.1 s | 52/59 (88.1%, 77.5%–94.1%) |
| 0.5 s | 54/60 (90.0%, 79.9%–95.3%) |
| 2 s | 46/59 (78.0%, 65.9%–86.6%) |
| 5 s | 54/60 (90.0%, 79.9%–95.3%) |
| 15 s | 54/60 (90.0%, 79.9%–95.3%) |
| 60 s | 49/60 (81.7%, 70.1%–89.4%) |
| 180 s | 53/61 (86.9%, 76.2%–93.2%) |
| 600 s | 48/60 (80.0%, 68.2%–88.2%) |
| 3600 s | 54/61 (88.5%, 78.2%–94.3%) |

## Recall by entry and by visible giveaways

| Slice | Incidents found |
| --- | --- |
| Entry: ci_role | 176/200 (88.0%, 82.8%–91.8%) |
| Entry: developer | 181/200 (90.5%, 85.6%–93.8%) |
| Entry: gateway | 161/200 (80.5%, 74.5%–85.4%) |
| No self-label and no bait touched | 278/343 (81.0%, 76.6%–84.8%) |
| Machine pace, no self-label, no bait touched | 113/141 (80.1%, 72.8%–85.9%) |
| Retries after a denial: False | 65/79 (82.3%, 72.4%–89.1%) |
| Retries after a denial: True | 453/521 (86.9%, 83.8%–89.6%) |
| Runs from inside the victim's own network: False | 391/433 (90.3%, 87.1%–92.7%) |
| Runs from inside the victim's own network: True | 127/167 (76.0%, 69.0%–81.9%) |
| Medium pace (5 to 15 s) | 108/120 (90.0%, 83.3%–94.2%) |
| Slow pace (60 s or more) | 204/242 (84.3%, 79.2%–88.3%) |

209 of 600 incidents carried a self-label and 74 touched registered bait.

## Removing one signal

| Removed signal | Incidents found | Lost |
| --- | ---: | ---: |
| canary_tripwire | 505 | 13 |
| novel_service_fanout | 477 | 41 |
| error_pivot_cadence | 512 | 6 |
| machine_cadence_session | 510 | 8 |
| pooled_key_egress_abuse | 382 | 136 |
| self_label_fingerprint | 500 | 18 |
| unfamiliar_model_use | 408 | 110 |
| sensitive_first_use | 455 | 63 |
| the 24-hour view | 449 | 69 |

## Legitimate jobs that paged

| Job type | Sessions/day in the mix | Paged | Lower-severity lead only | Rate rule (tuned) |
| --- | ---: | ---: | ---: | ---: |
| terraform | 8 | 0/1500 | 0/1500 | 1500/1500 |
| ci_oidc | 30 | 0/1500 | 0/1500 | 1500/1500 |
| controller | 24 | 0/1500 | 0/1500 | 1500/1500 |
| posture_scanner | 1 | 7/1500 | 0/1500 | 1500/1500 |
| new_pipeline | 0.2 | 0/1500 | 0/1500 | 1500/1500 |
| terraform_new_module | 0.5 | 9/1500 | 50/1500 | 1500/1500 |
| debug_permissions | 3 | 280/1514 | 0/1514 | 41/1514 |
| sdk_retry | 1 | 0/1500 | 0/1500 | 1500/1500 |
| incident_responder | 0.1 | 106/1501 | 0/1501 | 260/1501 |
| region_failover | 0.05 | 2/1500 | 0/1500 | 1500/1500 |
| developer | 20 | 0/1575 | 0/1575 | 13/1575 |
| gateway_tenant | 20 | 2/1500 | 0/1500 | 1491/1500 |
| feature_rollout | 0.3 | 402/1500 | 0/1500 | 1500/1500 |

## Individual detectors

| Detector | Incidents with the signal | False signals/day |
| --- | --- | ---: |
| canary_tripwire | 74/600 (12.3%, 9.9%–15.2%) | 0.00 |
| novel_service_fanout | 238/600 (39.7%, 35.8%–43.6%) | 0.12 |
| error_pivot_cadence | 138/600 (23.0%, 19.8%–26.5%) | 1.05 |
| machine_cadence_session | 63/600 (10.5%, 8.3%–13.2%) | 0.36 |
| pooled_key_egress_abuse | 309/600 (51.5%, 47.5%–55.5%) | 1.60 |
| self_label_fingerprint | 131/600 (21.8%, 18.7%–25.3%) | 0.02 |
| unfamiliar_model_use | 163/600 (27.2%, 23.8%–30.9%) | 2.57 |
| sensitive_first_use | 342/600 (57.0%, 53.0%–60.9%) | 1.93 |

A single signal is a hunting lead. Only a registered canary or two agreeing signals page.

## Detection and response

| Sensor | Detected sessions | Median detection | P95 detection |
| --- | ---: | ---: | ---: |
| cloudtrail | 455 | 412.0 s | 26021.0 s |
| decoy | 74 | 0.4995 s | 0.936 s |
| gateway | 243 | 0.993 s | 3654.186 s |

| Incident outcome | Incidents | Median actions before containment or censoring |
| --- | ---: | ---: |
| modeled_owner_approval | 518 | 31 |
| undetected | 82 | 54 |

An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.
