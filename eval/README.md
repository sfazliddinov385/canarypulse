# Evaluation protocol

Twenty independent synthetic environments each contribute 30 days with ten benign archetypes, five repetitions per archetype per day and two injected incidents per day. Tuning uses seeds 0–9. All reported quality metrics use seeds 10–19. A day of exposure is one environment-day. The 30-day warm-up is outside scored exposure. History updates at day boundaries using previously delivered records. Each new pipeline receives a new role.

## Sessions and evidence

The evaluator freezes its input at each poll. CloudTrail records have whole-second event times and triangular arrival lag (60 s minimum, 270 s mode, 570 s maximum). Local sensors have zero simulated transport lag. CloudTrail polls every minute, local sensors every second. Distinct credential sessions split on an event-time idle gap greater than five minutes. A gap of exactly five minutes stays in the session.

The ground-truth scorer independently splits the complete event timeline into credential sessions. For each visible prefix, the detector calculates its own session boundaries and evidence. Only after the predicates run is the resulting alert attributed to the complete session containing its first evidence timestamp. SQL session numbers can change after late events arrive. One hit credits exactly one complete session. The separate incident report rolls first detections across all sessions of an injected incident. Every session contributes to its detector's recall denominator, including isolated events. Wilson 95% intervals describe the sampled sessions; the shared generator limits independence.

## Tuning and comparisons

The tuning grid in detections/thresholds.yml covers every adjustable behavioral operating threshold, including time windows, event and network minima, and ratios. A deterministic coordinate sweep visits all listed alternatives using the tuning seeds. At each step it favors the predeclared false-alert budget, then recall, then fewer false alerts. A separate sweep selects a rate-only comparator at the same budget. The original 55-calls/minute comparator remains visible for comparison. The five-minute idle split, 30-day history, seven-day warm-up, CloudTrail two-second fast-gap definition, three-service/API minima and two-signal paging rule are fixed requirements of the design. Poll schedules, propagation and owner review describe the environment.

All full reproductions verify that the deployed YAML values equal the training selection. Session-level ablation removes one detector at a time. Cohort, per-session and per-incident values are available in evaluation.json, held-sessions.json and held-incidents.json. Graphs stratify the randomized observations by configured pace (0.1–600 seconds), the observed share of familiar calls (nearest 25 percentage points), and the distinct networks actually observed in each session. Day-scale incidents remain in aggregate metrics.

## Containment and censoring

Every incident reports the number of actions already observed on its event-time timeline at detection and at modeled containment, or the observed lower bound for a missed incident. Containment is accepted only when its entry, credential, active sessions and observed persistence paths have been accounted for in the dry-run graph. The simulated owner authorizes protected-role changes separately. Owner-review and propagation durations appear alongside the result. Delayed persistence evidence can extend containment time. Registering a decoy authorizes local action. A miss retains a null containment time and an explicit censoring flag.

External CloudTrail examples never participate in tuning. They have no ground truth for session-level recall. The separate loopback model trace contains observed timings, and the comparison with the published AWS delay figures uses the published aggregates.
