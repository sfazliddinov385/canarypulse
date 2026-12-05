# Unfamiliar model use on a gateway key

## Goal

Find a gateway key that asks for a model its tenant has not used, or pulls bulk output.

## ATT&CK hypothesis

[T1496](https://attack.mitre.org/techniques/T1496/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Compare each gateway request's model ID with the key's 30-day history, and flag bulk output. This is the what-it-asks-for half of gateway key abuse. The where-it-comes-from half is the network signal, so the two can agree without counting one fact twice.

## Blind spots

A caller who uses only the tenant's usual models at normal volume raises nothing. A key with under seven days of history cannot fire.

## Expected false positives

A tenant adopting a new model. A scheduled batch job.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector unfamiliar_model_use --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Check the tenant's change log for a model rollout or batch job before rotating the key.
