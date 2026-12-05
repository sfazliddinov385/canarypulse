# Evaluation protocol

Twenty independent synthetic accounts each contribute 30 days. Tuning uses seeds 0–9. All reported quality metrics use seeds 30–39, which no design or tuning step has seen. Two earlier held-out sets are retired and not reported. Seeds 10–19 were inspected while the network, model and sensitive-operation signals and the 24-hour view were designed. Seeds 20–29 were then scored once: the combined rule found 513 of 600 incidents at 0.77 false pages a day, but it paged on 7 of 4,500 routine Terraform, CI and controller sessions, which failed the gate below. That result led to the machine-paced-role rule, so those seeds cannot be reported as unseen either. The 30-day warm-up is outside scored exposure.

## What the generators may and may not do

Benign jobs and injected incidents draw API names from one catalog (eval/catalog.py). Both get their stage from the shared `stage_for` mapping and their history flags from the same enrichment. A generator never sets a stage, a novelty flag or any other detector input by hand, and a test enforces this.

Each account has 29 roles across eight kinds. Each role has its own set of calls, including a few it rarely uses. Thirteen job types run five times a day each, so rare jobs get enough samples: Terraform applies, CI deploys, controllers, a posture scanner, new pipelines with no history, Terraform runs that add a module, engineers debugging permissions, SDK retry storms, incident responders, region failovers, ordinary developer work, gateway tenants and unregistered feature rollouts, where an application role starts using services it never used. Session sizes run from 10 to 900 events. About 8% of benign sessions carry names that resemble framework labels, and 2% of scanner runs use a name that matches the label pattern.

Normal work also shows up on unfamiliar networks. Half the CI roles run on hosted runners. Engineers have a home provider, 10% of their sessions add a hotspot, and 5% come from two or three new networks while travelling. A failover arrives from two or three new addresses. Gateway tenants change a NAT address in 3% of sessions and move to a new NAT pool in 2%.

An incident steals one existing developer role, CI role or gateway key. Half the CI incidents, a fifth of the developer incidents and a tenth of the gateway incidents run from inside the victim's own network, so the network signal cannot see them. Its parameters are pace, number of actions (20 to 94), services touched (2 to 8), share of calls inside the stolen role's own set, source networks (1 to 10 of 60), self-label (35% of incidents, in the user agent, the session name or created resource names), persistence, and whether the caller retries with a neighbouring call after a denial (85%). GetCallerIdentity comes first in 80% of cloud incidents, later in 10% and never in 10%. Registered bait is exposed in half the incidents and used in a quarter of those, the share one published study reports. A bait touch is a separate credential on the decoy sensor.

## History and poisoning

Role history learns from every delivered event, including undetected incidents. An operation, network or model becomes familiar only after two distinct days of use inside 30 days. A single intrusion therefore cannot teach the baseline its own calls. Repeated undetected intrusions on the same role could, and this benchmark does not separate that effect.

## The 24-hour view

Every signal is computed twice: per five-minute credential session, and per credential over a 24-hour window. The 24-hour view counts only the signals that do not depend on speed (unfamiliar services, unfamiliar networks, anchored labels, unfamiliar model use and sensitive first use). Two of them page. A hit is credited to the session holding the first event of the window.

Each generated session has its own credential ID. The benchmark therefore does not test a long-lived key that its owner and an intruder both use on the same day. False pages from the 24-hour view are likely understated for that reason.

## False pages per day

Each job type's page rate is measured per session. The headline multiplies those rates by a declared daily mix (`per_day` in eval/benign/archetypes.py, about 108 sessions a day) and sums them. The mix is an assumption about one small organization. The per-job table in results/summary.md lets a reader apply a different mix.

A page is a registered canary, or two agreeing signals on a role with history outside a registered change window. Two agreeing signals on a cold role, or wholly inside a registered change window, are a lower-severity lead. This is the same rule report/packet.py applies. 80% of Terraform module additions are generated with a registered change.

## Units

Recall counts injected incidents, each once. An incident is found when any of its credential sessions pages. Session-level detail stays in results/held-sessions.json. Slow incidents split into many single-event sessions, so session counts are not a useful recall denominator.

## Sessions and evidence

The evaluator freezes its input at each poll. CloudTrail records have whole-second event times and triangular arrival lag (60 s minimum, 270 s mode, 570 s maximum). Local sensors have zero simulated transport lag. CloudTrail polls every minute, local sensors every second. Distinct credential sessions split on an event-time idle gap greater than five minutes. A gap of exactly five minutes stays in the session.

The ground-truth scorer independently splits the complete event timeline into credential sessions. For each visible prefix, the detector calculates its own session boundaries and evidence. Only after the predicates run is the resulting alert attributed to the complete session containing its first evidence timestamp. SQL session numbers can change after late events arrive. One hit credits exactly one complete session. The separate incident report rolls first detections across all sessions of an injected incident. Wilson 95% intervals describe the sampled incidents; the shared generator limits independence.

## Tuning and comparisons

The tuning grid in detections/thresholds.yml covers every adjustable behavioral operating threshold, including time windows, event and network minima, and ratios. A deterministic coordinate sweep visits all listed alternatives using the tuning seeds. At each step it favors zero pages on Terraform, CI and controller jobs, then the predeclared false-page budget, then incident recall, then fewer false pages.

The gate on routine automation changed once and the change is recorded here. It was zero pages on Terraform, CI and controller jobs. It is now at most one page per 1,000 such sessions on the held-out accounts. Zero pages across 4,500 held-out sessions cannot be assured by tuning on 4,500 others, and the seeds 20–29 run showed that. Tuning still aims for zero. A separate sweep selects a rate-only comparator at the same budget. The original 55-calls/minute comparator remains visible for comparison. The five-minute idle split, 30-day history, seven-day warm-up, CloudTrail two-second fast-gap definition, three-service/API minima and two-signal paging rule are fixed requirements of the design. Poll schedules, propagation and owner review describe the environment.

All full reproductions verify that the deployed YAML values equal the training selection. Session-level ablation removes one detector at a time. Cohort, per-session and per-incident values are available in evaluation.json, held-sessions.json and held-incidents.json. Graphs stratify incidents by configured pace (0.1–600 seconds), the observed share of familiar calls (nearest 25 percentage points), and the distinct networks actually observed. Day-scale incidents remain in aggregate metrics.

## Containment and censoring

Every incident reports the number of actions already observed on its event-time timeline at detection and at modeled containment, or the observed lower bound for a missed incident. Containment is accepted only when its entry, credential, active sessions and observed persistence paths have been accounted for in the dry-run graph. The simulated owner authorizes protected-role changes separately. Owner-review and propagation durations appear alongside the result. Delayed persistence evidence can extend containment time. Registering a decoy authorizes local action. A miss retains a null containment time and an explicit censoring flag.

External CloudTrail records never participate in tuning and have no 30-day history, so history-based signals cannot fire on them. results/public.json reports which signals fired per credential, including the 55-per-minute rate rule, on one real account hour (Invictus IR, Terraform plus Stratus Red Team) and three single-technique traces. The separate loopback model trace contains observed timings, and the comparison with the published AWS delay figures uses the published aggregates.
