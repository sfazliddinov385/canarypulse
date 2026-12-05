# Ordered operations and request cadence

## Goal

Identify a short session that does reconnaissance of at least two kinds (identity check, describe calls, list or get calls), then writes, with bursts and pauses.

## ATT&CK hypothesis

[T1580](https://attack.mitre.org/techniques/T1580/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Use credential-scoped sessions. Require the configured number of reconnaissance kinds and a write later than the first reconnaissance call. The order of the reconnaissance kinds does not matter, because intrusions often begin with GetCallerIdentity. Apply source-specific clock precision, observed pauses, the configured duration and the event minimum.

## Blind spots

Incomplete telemetry can omit a stage. Whole-second trail timestamps limit resolution. A session throttled past the fast-gap share is missed; see recall by pace in eval/results/summary.md. A read-only intrusion has no write and is missed.

## Expected false positives

Terraform deployments, CI jobs and controllers follow the same shape. The signal therefore does not count for a role whose own history is machine-paced: one with 20 or more rapid calls on two distinct days in 30. For such a role this signal says nothing new, so an intruder using a stolen automation role gets no cadence vote. New pipelines without history can still raise it. It is a vote, never a page on its own.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector machine_cadence_session --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Check the issuing role, scheduled deployment and individual write before proposing a response.
