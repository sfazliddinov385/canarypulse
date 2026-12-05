# Held-out operating results

| Rule | Held-out recall (95% Wilson interval) | False alerts/day | CloudTrail median | Decoy median | Gateway median |
| --- | --- | ---: | ---: | ---: | ---: |
| Combined | 335/600 (55.8%, 51.8%–59.8%) | 0.33 | 336.5 s | 12.4 s | 26.1 s |
| Rate only | 0/600 (0.0%, 0.0%–0.6%) | 39.96 | — | — | — |

## Removing one signal

| Removed signal | Hits | Recall | Lost hits |
| --- | ---: | ---: | ---: |
| canary_tripwire | 253 | 42.2% | 82 |
| novel_service_fanout | 328 | 54.7% | 7 |
| error_pivot_cadence | 247 | 41.2% | 88 |
| machine_cadence_session | 276 | 46.0% | 59 |
| pooled_key_egress_abuse | 334 | 55.7% | 1 |
| self_label_fingerprint | 282 | 47.0% | 53 |

## Legitimate jobs that paged

| Job type | Combined | Rate only |
| --- | ---: | ---: |
| terraform | 0 | 1500 |
| ci_oidc | 0 | 1500 |
| controller | 0 | 1500 |
| posture_scanner | 0 | 1500 |
| new_pipeline | 0 | 1489 |
| terraform_new_module | 100 | 1500 |
| debug_permissions | 0 | 0 |
| sdk_retry | 0 | 1500 |
| incident_responder | 0 | 0 |
| region_failover | 0 | 1500 |
