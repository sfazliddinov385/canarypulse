# Correlated credential activity

## Goal

Page on a registered tripwire or agreement among two distinct behavioral signal families.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Keep evidence inside a credential session split at five minutes of inactivity. The policy for paging is shared by the runtime query and evaluation.

## Blind spots

Several benign observations can have a common cause. Multiple isolated single-family hits will remain leads.

## Expected false positives

A large approved deployment or permission investigation can trigger related detectors together.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector correlation --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review all linked event IDs, consult the service owner and submit the appropriately scoped containment proposal.
