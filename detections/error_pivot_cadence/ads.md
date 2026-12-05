# Changes after a denied request

## Goal

Identify denied calls to operations the role has no history of using, each followed quickly by a different call.

## ATT&CK hypothesis

[T1087.004](https://attack.mitre.org/techniques/T1087/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Within one credential session, count denials on operations outside the role's 30-day history. Compare the API and argument digest of the next call to the denied one. Require the configured number of such denials, several APIs and the configured share of changed follow-ups inside the time bound. Denials on familiar operations are ignored: a posture scanner is refused the same calls every day and a Terraform run sees occasional refusals on calls it always makes.

## Blind spots

Equal CloudTrail timestamps cannot establish order. An isolated denied call gives insufficient context. A cold role has no history, so this signal cannot fire for it. A caller that stays inside the role's usual operations, or pre-checks permissions, produces no novel denials.

## Expected false positives

Engineers debugging access to an operation they have not used before. Incident responders exploring from a rarely used role. A posture scanner on the first days after its scope grows.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector error_pivot_cadence --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review changed requests in event order and compare with a documented IAM change or support investigation.
