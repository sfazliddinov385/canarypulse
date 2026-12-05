# Unfamiliar APIs across cloud services

## Goal

Surface broad API use outside a mature role’s 30-day history.

## ATT&CK hypothesis

[T1526](https://attack.mitre.org/techniques/T1526/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Count distinct unfamiliar service/API pairs divided by all distinct pairs. Require the configured service minimum and a warm role baseline.

## Blind spots

Sparse historical coverage can distort novelty. Activity within established operations contributes no novelty.

## Expected false positives

A new Terraform module or an authorized scanner gaining a new scope.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector novel_service_fanout --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review the deployment change and its role owner alongside the newly observed operations.
