# Credential use from unfamiliar networks

## Goal

Find a cloud role or gateway key used from networks it has no history of using.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Count distinct source networks in the session that the role has not used on two distinct days in 30. Raise the signal at the configured minimum. The source network does not depend on how fast the caller moves. Model use is a separate signal (unfamiliar_model_use).

## Blind spots

Coverage requires a usable network baseline. A caller routed through the role's usual network raises nothing. A static IP-to-network table stands in for real network enrichment.

## Expected false positives

NAT migration, multi-region failover and legitimate multi-region clients.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector pooled_key_egress_abuse --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Review network changes and the gateway usage record. Request a scoped credential rotation where warranted.
