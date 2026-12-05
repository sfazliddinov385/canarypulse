# Changes after a denied request

## Goal

Identify a sequence of denied operations followed by changes in the next observed call.

## ATT&CK hypothesis

[T1087.004](https://attack.mitre.org/techniques/T1087/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Within one credential session, compare the API and argument digest to the preceding denied request. Count eligible changes across multiple APIs. Use the configured time bound and rate.

## Blind spots

Equal CloudTrail timestamps cannot establish order. An isolated denied call gives insufficient context.

## Expected false positives

Engineers debugging permissions and cloud posture scanners.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector error_pivot_cadence --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review changed requests in event order and compare with a documented IAM change or support investigation.
