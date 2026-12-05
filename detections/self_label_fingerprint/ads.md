# Anchored labels in identity and resource names

## Goal

Identify an intent identifier paired with a recognized framework label as contextual evidence.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Match the configured anchored expression in normalized session names, resource names and user-agent strings, including denied requests. Count this family only once.

## Blind spots

The signal depends on self-reported names. An identifier alone has little evidentiary value.

## Expected false positives

Build IDs, internationalization labels and authorized testing-team names.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector self_label_fingerprint --negative-control`. The comparator checks actor and evidence IDs in both engines. Held-out results appear in eval/results/summary.md.

## Response

Inspect the full name and the corroborating signal in the same session before paging.
