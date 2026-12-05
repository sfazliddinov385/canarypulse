# First use of a high-impact operation

## Goal

Find a role with history making its first use of an operation an attacker needs to gain or keep access.

## ATT&CK hypothesis

[T1098.001](https://attack.mitre.org/techniques/T1098/001/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Mark operations on the versioned list in detections/sensitive_operations.json: new keys, users and policies, secret and parameter reads, remote commands, logging changes and scheduled rules. Raise the signal when a role with at least seven days of history uses one it has not used on two distinct days in 30. One call is enough, at any pace.

## Blind spots

An attacker who needs none of the listed operations, or who steals a role that already uses them. The list is a judgment call and will miss operations it does not name.

## Expected false positives

A real change in a team's duties. A Terraform run that adds an IAM or secrets module. An engineer granted a new permission.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector sensitive_first_use --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Confirm the change with the role owner. Treat an unexplained new key, user or policy as persistence until shown otherwise.
