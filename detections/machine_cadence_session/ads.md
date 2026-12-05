# Ordered operations and request cadence

## Goal

Identify a short session containing ordered discovery, identity, enumeration and write stages alongside bursts and pauses.

## ATT&CK hypothesis

[T1580](https://attack.mitre.org/techniques/T1580/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Use credential-scoped event order, strict stage progression, source-specific clock precision and observed pauses. Check the configured duration and event minimum.

## Blind spots

Incomplete telemetry can omit a stage. Whole-second trail timestamps limit resolution.

## Expected false positives

Terraform deployments and CI jobs can follow the same stages.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector machine_cadence_session --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Check the issuing role, scheduled deployment and individual write before proposing a response.
