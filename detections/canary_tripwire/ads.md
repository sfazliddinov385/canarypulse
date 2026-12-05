# Registered canary use

## Goal

Identify an observed use of a monitored decoy credential, account or MCP tool.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Match the trusted registry at ingestion and retain the request ID. This signal can page independently.

## Blind spots

An untouched decoy produces no observation. A fake key sent to an unrelated endpoint supplies no local evidence.

## Expected false positives

Approved credential-validation jobs and secret scanners that test a discovered identifier.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector canary_tripwire --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Check whether the caller was an authorized tester. Retire the registered identifier and block the source at the decoy.
