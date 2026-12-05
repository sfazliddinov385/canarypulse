# Two speed-independent signals within 24 hours

## Goal

Catch a patient intruder whose steps are too far apart to share a five-minute session.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Run the same session logic with the idle split widened from five minutes to 24 hours. Count only the signals that do not depend on speed: unfamiliar services, unfamiliar networks, anchored labels, unfamiliar model use and sensitive first use. Two of them on one credential inside the window raise an alert.

## Blind spots

A caller who uses only the role's usual operations from its usual network raises nothing here at any pace. Only a canary catches that case. Steps more than 24 hours apart fall into separate windows. The benchmark gives each session its own credential, so it does not test a long-lived key shared by its owner and an intruder on the same day.

## Expected false positives

An engineer who travels and takes on new work the same day. A team rolling out a new service from a new office.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector slow_correlation --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review the whole day for the credential in time order and confirm each unfamiliar item with its owner.
