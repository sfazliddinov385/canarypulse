# One new source on several roles

## Goal

Catch one source that tries several stolen credentials a little each. No single credential does enough to raise two signals.

## ATT&CK hypothesis

[T1078.004](https://attack.mitre.org/techniques/T1078/004/). The mapping describes one possible behavior; the alert alone cannot establish intent.

## Strategy

Every other signal compares one credential with its own history. This one looks across credentials. For each network and UTC day it counts the roles that have history and for which that network is new. Three or more roles raise an alert. It is re-run every hour over the day so far.

This signal was added after a replay of a real AI-assisted intrusion raised no alert: one address used eight identities for one to three calls each. See [the write-up](../../docs/real-case-cyberstrikeai.md).

## Blind spots

A source that uses one or two credentials a day. A source that rotates its address for each credential. A source inside a network the roles already use. Activity spread over several days is counted per day.

## Expected false positives

Several roles start working from one new place on the same day: a new office, a new VPN exit, a new CI runner range, a failover. Register planned moves as change so they are a lead and not a page.

## Validation

Run the positive and benign fixtures with `python scripts/parity.py --detector shared_new_source --negative-control`. The comparator checks network and evidence IDs in both engines. Held-out results, including a benign job that moves several roles to a new network, appear in eval/results/summary.md.

## Response

List every role seen from the network that day. Confirm with one owner whether the place is theirs. If it is not, treat every credential seen there as exposed.
