# CanaryPulse

CanaryPulse is a detection engineering project. It looks at cloud logs and tries to tell an AI-driven attacker apart from normal automation.

## The problem

Attack tools driven by AI models can now break into a cloud account and act in seconds. The usual defense is a rate limit: raise an alarm when one account makes too many calls too fast.

That does not work well. Normal tools such as Terraform and CI pipelines are just as fast, so a rate limit fires on them all day.

CanaryPulse asks a different question. It does not ask "is this fast?" It asks "is this account doing things it has never done before, and does it keep trying new things after being told no?"

## Results

<!-- results:start -->

| Method | Fast attacks caught | Slow attacks caught | All attacks caught | False alarms per day |
| --- | --- | --- | --- | ---: |
| CanaryPulse (all rules together) | 210 of 240 (88%) | 206 of 241 (85%) | 522 of 600 (87%) | 0.6 |
| Simple rate limit, best setting | 190 of 240 (79%) | 26 of 241 (11%) | 222 of 600 (37%) | 85.2 |
| Simple rate limit, 55 calls a minute | 13 of 240 (5%) | 3 of 241 (1%) | 16 of 600 (3%) | 59.3 |

These numbers come from a test on 8.1 million made-up log events across 20 pretend cloud accounts, 30 days each. The rules were tuned on 10 accounts and scored on 10 others that were never used for tuning, which held 600 planted attacks and 27,877 normal sessions. In two of every three attacks the attacker uses a long-lived key that its real owner also uses that day. A fast attack leaves 2 seconds or less between actions, or copies the timing AWS published for a real case. A slow attack waits a minute or more between actions. False alarms per day assumes the daily workload of a small company. A fast attack that is caught is typically flagged 4 minutes after it starts, most of which is AWS delivering its logs. A slow one takes about 49 minutes, because its evidence builds up over the day.

<!-- results:end -->

![Share of attacks caught, by time between actions](eval/results/recall-by-delay.png)

**How to read this**

- CanaryPulse catches about 87 of every 100 attacks, fast or slow, and raises less than one false alarm a day.
- A rate limit catches about four in five fast attacks and about one in ten slow ones. It also raises about 85 false alarms a day. No team can work with that.
- Slow attacks are caught because the project also looks at each credential over a full day, using signals that do not depend on speed.
- Most of the test attacks are the hard kind: the attacker steals a key that its real owner keeps using the same day. 343 of 400 of those are caught.

[Full results](eval/results/summary.md) · [One-minute demo video](docs/demo.mp4) · [Terminal recording](docs/demo.cast)

## What it does not do

- All attack numbers come from made-up data. The rules for making that data are in the [test method](eval/README.md).
- **It missed a real case.** A real AI-run AWS break-in from October 2026 was rebuilt from a public report and replayed. CanaryPulse raised no alarm, only three low-priority leads. The attacker used eight stolen identities for one to three calls each, all from one address, and these rules never look across identities. A plain rate limit caught that case's one burst. [What happened and why](docs/real-case-cyberstrikeai.md)
- About 13 of every 100 attacks get through. Most of them use only the stolen account's normal calls and leave no name tag.
- When the attacker works from inside the victim's own network, it catches 126 of 158. From outside it catches 396 of 442.
- Stolen AI gateway keys are the weakest case: 158 of 200 caught.
- Some normal work sets it off. A team shipping a new feature without telling anyone raised an alarm in 397 of 1500 sessions. An engineer fixing a permission problem did so in 108 of 817.
- Slow attacks are caught slowly. The typical one is flagged after 49 minutes, and one in ten takes more than 8 hours.
- Shared keys are tested, but only at the volume of a small company: about three sessions a day on each engineer key. A busier key gives the daily view more chances to raise a false alarm.
- An earlier version of this test failed its own false-alarm limit (1.04 a day against a limit of 1.0). The rules and the test were fixed and re-run on accounts never seen before. The failed run is recorded in the [test method](eval/README.md).
- On [one hour of real logs](eval/results/public.json) the rate limit fired on a real Terraform account. Most CanaryPulse rules could not run there, because they need 30 days of history.
- The Splunk check uses small test files, not a full log index. The queries changed in this version, so the saved Splunk result is out of date until the check is run again. [Status](docs/spec-checkpoints.md)
- The tarpit is measured against a script on one machine. Nobody knows how a real attacker reacts to it.
- The AI agent timing test is one short run on one machine.
- It can say an account is behaving oddly. It cannot prove an AI agent is behind it.

## How it works

**1. Eight signals.** Each one looks for one kind of odd behavior.

| Signal | What it looks for | Works on slow attackers |
| --- | --- | --- |
| Canary tripwire | Someone used a fake key that was planted as a trap | Yes |
| New services | An account suddenly uses many services it never used in 30 days | Yes |
| New network | An account shows up from networks it has never used | Yes |
| Sensitive first use | An account does something powerful for the first time, such as making a new key | Yes |
| Unfamiliar model | An AI gateway key asks for a model its owner never uses | Yes |
| Name tags | Attack tools that label their own work, such as `pentest-i041` | Yes |
| Error pivots | An account is refused, then at once tries something a little different | No |
| Machine cadence | Looking around, then making changes, in fast bursts with pauses | No |

**2. Two must agree.** A trap being touched raises an alarm on its own. Anything else needs two signals on the same credential. One signal alone is only a lead to look into.

**The daily view.** Signals are checked twice: inside short sessions, and across the whole day for each credential, re-checked every hour. A patient attacker who waits an hour between steps is caught by the daily check. In the daily view a new network only counts when something else new was done from that network. Otherwise an engineer who works from a hotel in the morning and changes a permission from the office in the afternoon would look like an attacker.

**3. History per role.** The project learns what each role normally does. A call counts as normal only after the role has used it on two different days.

**4. Safe response.** It never locks out a shared CI role or an emergency account by itself. It writes a plan and asks a person. It also checks that the plan closes every path the attacker has, and counts the CI jobs the plan would break.

**5. No AI in the decision.** The detection and response code uses fixed rules. A language model is used only in one test, to act as a harmless agent.

Each signal has its own folder in [detections/](detections/) with a write-up, the Splunk query, the SQL query and test cases.

## Try it

You need Python 3.11 or newer.

```shell
python -m pip install -e ".[dev]"
python -m pytest -q
canarypulse demo --out .local/case
canarypulse demo --case ci
```

To rebuild every number and chart from scratch (about 20 minutes, needs git):

```shell
python reproduce.py
```

To check your own CloudTrail file:

```shell
canarypulse detect my-cloudtrail.json --history earlier-trail.json --out .local/review
```

To get Splunk searches that read raw CloudTrail events, plus the history files they need:

```shell
canarypulse baseline last-30-days.json --out lookups
canarypulse query correlation spl --source cloudtrail
```

More commands: `canarypulse --help`.

## How it was checked

- **Tests.** 58 automated tests cover the signals, the response rules, the tarpit and the data generator.
- **Splunk.** An earlier version of all ten queries was run in a real Splunk container and gave the same rows as the SQL version. The queries have changed since, and a check of the searches that read raw CloudTrail was added. Both need a new run. [How to run it](docs/splunk-parity.md) · [Saved result](eval/results/parity.json)
- **Fair scoring.** The test data never tells a signal the answer. Attacks and normal jobs are built from the same list of real AWS call names, and a test enforces this. The final numbers come from 10 accounts that were never looked at while the rules were being designed. Four earlier sets were looked at and thrown out, including one that failed. [Details](eval/README.md)
- **Repeatable.** Running the full test twice gives the same numbers.
- **Response rules.** Random inputs are thrown at the policy to confirm it never auto-locks a protected account. Four incomplete response plans are each shown to leave the attacker a way in. Install OPA 1.23.0 and Regal 0.43.0, then run `python scripts/check_policy.py`.
- **Traps.** `python scripts/check_bait.py` confirms the fake keys look real to two common secret scanners. [Trap setup, including a real AWS option](docs/deployment-notes.md)
- **A real case.** The steps of a real AI-run break-in, taken from a public report, are replayed through the rules, and the result is saved as it came out: a miss. A test fails if the rules change and the saved result is not updated. [Write-up](docs/real-case-cyberstrikeai.md)
- **Tarpit.** After a trap is touched, every later request from that source is slowed, up to a fixed time budget. Against a script, it added 4.0 seconds over six requests. [How it works](docs/deployment-notes.md) · [Saved measurement](eval/results/local-sensor.json)
- **Agent timing.** A local model ran a small agent loop against the decoy. The saved run is short (four calls). A longer run of 50 calls is ready to record. [Measured gaps](eval/results/local-model-gaps.png)

## More detail

- [Test method](eval/README.md)
- [Threat model](docs/threat-model.md)
- [Log sources and timing](docs/data-sources.md)
- [Response rules](docs/containment.md)
- [Sources for outside claims](docs/claims-and-sources.md)
- [What was run and when](docs/spec-checkpoints.md)
- [Example case file](eval/results/example-case/case.md)
