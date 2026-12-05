# Two speed-independent signals on one credential in one day

## Goal

Catch a patient intruder whose steps are too far apart to share a five-minute session.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Run the same logic with events grouped by credential and UTC calendar day in place of five-minute sessions, and re-run it every hour over the day so far. Count only the signals that do not depend on speed: unfamiliar services, anchored labels, unfamiliar model use and sensitive first use. Two of them on one credential in one day raise an alert.

Unfamiliar networks are handled differently here. On a long-lived key the owner's whole day is in the same group, so "the engineer was at a hotel in the morning" and "the engineer changed an IAM policy from the office in the afternoon" would add up to two signals. In this view unfamiliar networks therefore count only when something else new came from those networks: an unfamiliar operation, a sensitive first use, an unfamiliar model, or a label.

## Blind spots

A caller who uses only the role's usual operations from its usual network raises nothing here at any pace. Only a canary catches that case. Work that straddles midnight UTC is split across two days. An intruder inside the owner's own network gets no help from the network rule and needs two of the other signals.

## Expected false positives

An engineer who travels and does new sensitive work from the road the same day. A team rolling out a new service that also touches sensitive operations.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector slow_correlation --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review the whole day for the credential in time order and confirm each unfamiliar item with its owner.
