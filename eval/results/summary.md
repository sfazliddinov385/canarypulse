# Held-out operating results

| Rule | Held-out session recall (95% Wilson interval) | False alerts/day | CloudTrail median | Decoy median | Gateway median |
| --- | --- | ---: | ---: | ---: | ---: |
| Combined | 358/4325 (8.3%, 7.5%–9.1%) | 0.29 | 344.0 s | 2.6 s | 32.9 s |
| Rate only (tuned) | 0/4325 (0.0%, 0.0%–0.1%) | 0.00 | — | — | — |
| Rate only (55/min reference) | 0/4325 (0.0%, 0.0%–0.1%) | 39.96 | — | — | — |

## Removing one signal

| Removed signal | Hits | Recall | Lost hits |
| --- | ---: | ---: | ---: |
| canary_tripwire | 279 | 6.5% | 79 |
| novel_service_fanout | 352 | 8.1% | 6 |
| error_pivot_cadence | 256 | 5.9% | 102 |
| machine_cadence_session | 293 | 6.8% | 65 |
| pooled_key_egress_abuse | 357 | 8.3% | 1 |
| self_label_fingerprint | 300 | 6.9% | 58 |

## Legitimate jobs that paged

| Job type | Combined | Rate only |
| --- | ---: | ---: |
| terraform | 0 | 0 |
| ci_oidc | 0 | 0 |
| controller | 0 | 0 |
| posture_scanner | 0 | 0 |
| new_pipeline | 0 | 0 |
| terraform_new_module | 86 | 0 |
| debug_permissions | 0 | 0 |
| sdk_retry | 0 | 0 |
| incident_responder | 0 | 0 |
| region_failover | 0 | 0 |

## Individual detectors

| Detector | Detected sessions | Recall (95% Wilson interval) | False alerts/day |
| --- | ---: | --- | ---: |
| canary_tripwire | 150/4325 | 3.5% (3.0%–4.1%) | 0.000 |
| novel_service_fanout | 38/4325 | 0.9% (0.6%–1.2%) | 1.000 |
| error_pivot_cadence | 331/4325 | 7.7% (6.9%–8.5%) | 18.667 |
| machine_cadence_session | 210/4325 | 4.9% (4.3%–5.5%) | 0.000 |
| pooled_key_egress_abuse | 7/4325 | 0.2% (0.1%–0.3%) | 0.000 |
| self_label_fingerprint | 2242/4325 | 51.8% (50.3%–53.3%) | 0.000 |

## Detection and response

| Sensor | Detected sessions | Median detection | P95 detection |
| --- | ---: | ---: | ---: |
| cloudtrail | 135 | 344.0 s | 760.0 s |
| decoy | 150 | 2.6215 s | 185.588 s |
| gateway | 73 | 32.868 s | 528.311 s |

| Incident outcome | Incidents | Median actions before containment or censoring |
| --- | ---: | ---: |
| modeled_owner_approval | 208 | 34 |
| automatic | 150 | 2 |
| undetected | 242 | 33 |

An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.
