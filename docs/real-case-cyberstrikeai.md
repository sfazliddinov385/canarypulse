# A real AI-run break-in, replayed

## What this is

Elastic Security Labs published a report on a real intrusion: one server running the CyberStrikeAI attack tooling used stolen credentials for eight AWS identities in four accounts between 30 September and 16 October 2026. [Their report](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)

Elastic did not publish the raw logs. They did publish which identity made which call, in what order, and the gaps between calls. `eval/datasets/cyberstrike_replay.py` rebuilds that sequence as CloudTrail records and runs the CanaryPulse rules on it.

This is a reconstruction. Account IDs, key IDs, times of day, the source address and two weeks of ordinary activity for each identity are invented, because the report does not give them. The order, the gaps, the identities and the single source address come from the report.

## Result

**CanaryPulse raised no alarm on any of the four active days.**

| Day | Intruder calls | Identities used | Alarms | Single signals (leads only) |
| --- | ---: | ---: | ---: | --- |
| 30 Sep | 65 | 5 | 0 | Sensitive first use, on the application role |
| 1 Oct | 8 | 6 | 0 | Sensitive first use, on the application role |
| 2 Oct | 2 | 1 | 0 | Sensitive first use, on the container role |
| 16 Oct | 3 | 3 | 0 | none |

The result is the same under both readings of what was normal for each identity (see the top of the replay file).

A plain rate limit did better on this case. On 30 September one stolen session read the start-up data of 56 instances inside one second. That is over both rate thresholds in this project (15 and 55 calls a minute). The rate limit saw nothing on the other three days.

## Why it was missed

1. **Each identity was used for one to three calls.** CanaryPulse needs two signals on the same credential. No single credential did enough.
2. **Everything came from one address.** The network signal needs two unfamiliar networks.
3. **The burst was one call repeated.** The new-services signal needs several different services. The machine-cadence signal needs looking around followed by a change.
4. **The thing that ties the case together is the address.** One address that none of these identities had used before showed up on five identities on the first day and six on the second. CanaryPulse compares each credential with its own history and never looks across credentials.
5. **The attacker came back after 14 days.** The daily view cannot link that to the first three days.

Elastic reached a similar conclusion about their own rules: six of them each caught a piece, and the fix they describe is to correlate by source address over a flexible window.

## What this means for the headline numbers

The 600 test attacks each steal one credential and do 20 to 94 things with it. This real case stole eight credentials and did very little with each. The benchmark does not contain that pattern, so the benchmark result says nothing about it. A defender relying on these rules alone would have had three low-priority leads and no page.

## What would close the gap

A signal that looks across credentials: one unfamiliar address or network seen on several roles in one day. It is not built. It would need its own false-alarm test, because a new office, a new VPN exit or a new CI runner range also puts one new network on many roles at once.

Run it again with `python -m eval.datasets.cyberstrike_replay`. The saved output is `eval/results/real-case-cyberstrikeai.json`.
