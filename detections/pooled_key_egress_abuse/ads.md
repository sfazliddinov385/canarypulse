# Credential use from unfamiliar networks

## Goal

Find a gateway credential used on several new networks together with unfamiliar model use or bulk reads.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Compare distinct networks and model IDs against prior role context. Combine the network and gateway conditions inside a single credential session.

## Blind spots

Coverage requires a gateway observation and a usable network baseline.

## Expected false positives

NAT migration, multi-region failover and legitimate multi-region clients.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector pooled_key_egress_abuse --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review network changes and the gateway usage record. Request a scoped credential rotation where warranted.
