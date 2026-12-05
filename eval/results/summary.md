# Held-out operating results

Recall counts injected incidents, each once. False pages per day apply the declared daily session mix in eval/benign/archetypes.py to each job type's measured page rate.

| Rule | Machine-pace incidents found (95% Wilson interval) | All incidents found | False pages/day | CloudTrail median | Gateway median | Decoy median |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Combined | 150/239 (62.8%, 56.5%–68.6%) | 285/600 (47.5%, 43.5%–51.5%) | 0.70 | 336 s | 6 s | 1 s |
| Rate only (tuned) | 186/239 (77.8%, 72.1%–82.6%) | 186/600 (31.0%, 27.4%–34.8%) | 84.85 | 346 s | 28 s | — |
| Rate only (55/min reference) | 10/239 (4.2%, 2.3%–7.5%) | 10/600 (1.7%, 0.9%–3.0%) | 59.24 | 492 s | 49 s | — |

## Recall by pace

| Gap between actions | Incidents found |
| --- | --- |
| MadPot profile | 39/60 (65.0%, 52.4%–75.8%) |
| 0.1 s | 32/59 (54.2%, 41.7%–66.3%) |
| 0.5 s | 40/60 (66.7%, 54.1%–77.3%) |
| 2 s | 39/60 (65.0%, 52.4%–75.8%) |
| 5 s | 39/60 (65.0%, 52.4%–75.8%) |
| 15 s | 41/61 (67.2%, 54.7%–77.7%) |
| 60 s | 11/60 (18.3%, 10.6%–29.9%) |
| 180 s | 26/61 (42.6%, 31.0%–55.1%) |
| 600 s | 10/59 (16.9%, 9.5%–28.5%) |
| 3600 s | 8/60 (13.3%, 6.9%–24.2%) |

## Recall by entry and by visible giveaways

| Slice | Incidents found |
| --- | --- |
| Entry: ci_role | 127/200 (63.5%, 56.6%–69.9%) |
| Entry: developer | 109/200 (54.5%, 47.6%–61.3%) |
| Entry: gateway | 49/200 (24.5%, 19.1%–30.9%) |
| No self-label and no bait touched | 100/327 (30.6%, 25.8%–35.8%) |
| Machine pace, no self-label, no bait touched | 67/136 (49.3%, 41.0%–57.6%) |
| Retries after a denial: False | 38/95 (40.0%, 30.7%–50.1%) |
| Retries after a denial: True | 247/505 (48.9%, 44.6%–53.3%) |

210 of 600 incidents carried a self-label and 92 touched registered bait.

## Removing one signal

| Removed signal | Incidents found | Lost |
| --- | ---: | ---: |
| canary_tripwire | 233 | 52 |
| novel_service_fanout | 225 | 60 |
| error_pivot_cadence | 241 | 44 |
| machine_cadence_session | 263 | 22 |
| pooled_key_egress_abuse | 265 | 20 |
| self_label_fingerprint | 249 | 36 |

## Legitimate jobs that paged

| Job type | Sessions/day in the mix | Paged | Lower-severity lead only | Rate rule (tuned) |
| --- | ---: | ---: | ---: | ---: |
| terraform | 8 | 0/1500 | 0/1500 | 1500/1500 |
| ci_oidc | 30 | 0/1500 | 0/1500 | 1500/1500 |
| controller | 24 | 0/1500 | 0/1500 | 1500/1500 |
| posture_scanner | 1 | 0/1500 | 0/1500 | 1500/1500 |
| new_pipeline | 0.2 | 0/1500 | 0/1500 | 1500/1500 |
| terraform_new_module | 0.5 | 6/1500 | 18/1500 | 1500/1500 |
| debug_permissions | 3 | 352/1519 | 0/1519 | 60/1519 |
| sdk_retry | 1 | 0/1500 | 0/1500 | 1500/1500 |
| incident_responder | 0.1 | 91/1500 | 0/1500 | 239/1500 |
| region_failover | 0.05 | 0/1500 | 0/1500 | 1500/1500 |
| developer | 20 | 0/1588 | 0/1588 | 9/1588 |
| gateway_tenant | 20 | 0/1500 | 0/1500 | 1489/1500 |

## Individual detectors

| Detector | Incidents with the signal | False signals/day |
| --- | --- | ---: |
| canary_tripwire | 92/600 (15.3%, 12.7%–18.4%) | 0.00 |
| novel_service_fanout | 248/600 (41.3%, 37.5%–45.3%) | 1.86 |
| error_pivot_cadence | 173/600 (28.8%, 25.4%–32.6%) | 1.76 |
| machine_cadence_session | 152/600 (25.3%, 22.0%–29.0%) | 14.22 |
| pooled_key_egress_abuse | 121/600 (20.2%, 17.2%–23.6%) | 0.00 |
| self_label_fingerprint | 139/600 (23.2%, 20.0%–26.7%) | 0.02 |

A single signal is a hunting lead. Only a registered canary or two agreeing signals page.

## Detection and response

| Sensor | Detected sessions | Median detection | P95 detection |
| --- | ---: | ---: | ---: |
| cloudtrail | 208 | 336.5 s | 922.0 s |
| decoy | 92 | 0.535 s | 0.938 s |
| gateway | 25 | 6.37 s | 356.401 s |

| Incident outcome | Incidents | Median actions before containment or censoring |
| --- | ---: | ---: |
| modeled_owner_approval | 285 | 42 |
| undetected | 315 | 57 |

An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.
