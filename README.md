# CanaryPulse

CanaryPulse is a detection engineering project. It looks at cloud logs and tries to tell an AI-driven attacker apart from normal automation.

## The problem

Attack tools driven by AI models can now break into a cloud account and act in seconds. The usual defense is a rate limit: raise an alarm when one account makes too many calls too fast.

That does not work well. Normal tools such as Terraform and CI pipelines are just as fast, so a rate limit fires on them all day.

CanaryPulse asks a different question. It does not ask "is this fast?" It asks "is this account doing things it has never done before, and does it keep trying new things after being told no?"

## Results

<!-- results:start -->

| Method | Fast attacks caught | All attacks caught | False alarms per day | Typical time to alert (CloudTrail) |
| --- | --- | --- | ---: | ---: |
| CanaryPulse (all rules together) | 150 of 239 (63%) | 285 of 600 (48%) | 0.7 | 6 min |
| Simple rate limit, best setting | 186 of 239 (78%) | 186 of 600 (31%) | 84.9 | 6 min |
| Simple rate limit, 55 calls a minute | 10 of 239 (4%) | 10 of 600 (2%) | 59.2 | 8 min |

These numbers come from a test on 6.4 million made-up log events across 20 pretend cloud accounts, 30 days each. The rules were tuned on 10 accounts and scored on the other 10, which held 600 planted attacks and 18,107 normal sessions. A fast attack leaves 2 seconds or less between actions, or copies the timing AWS published for a real case (239 of the attacks). False alarms per day assumes the daily workload of a small company. CloudTrail logs arrive a few minutes late, and that delay is included in the time to alert.

<!-- results:end -->

![Share of attacks caught, by time between actions](eval/results/recall-by-delay.png)

**How to read this**

- CanaryPulse catches about two out of three fast attacks and raises less than one false alarm a day.
- A rate limit can catch more fast attacks, but only by raising about 85 false alarms a day. No team can work with that.
- The chart shows the weak spot. When an attacker waits a minute or more between actions, most attacks get through.

[Full results](eval/results/summary.md) · [One-minute demo video](docs/demo.mp4) · [Terminal recording](docs/demo.cast)

## What it does not do

- All attack numbers come from made-up data. The rules for making that data are in the [test method](eval/README.md).
- If the attacker leaves no name tag and does not touch a trap, it catches 67 of 136 fast attacks.
- Slow attackers mostly get through.
- Stolen AI gateway keys are caught in only 49 of 200 cases.
- Some normal work sets it off. An engineer fixing a permission problem raised an alarm in 352 of 1519 sessions.
- On [one hour of real logs](eval/results/public.json) the rate limit fired on a real Terraform account. Most CanaryPulse rules could not run there, because they need 30 days of history.
- The Splunk check uses small test files, not a full log index.
- The AI agent timing test is one short run on one machine.
- It can say an account is behaving oddly. It cannot prove an AI agent is behind it.

## How it works

**1. Six signals.** Each one looks for one kind of odd behavior.

| Signal | What it looks for |
| --- | --- |
| Canary tripwire | Someone used a fake key that was planted as a trap |
| New services | An account suddenly uses many services it never used in 30 days |
| Error pivots | An account is refused, then at once tries something a little different |
| Machine cadence | Looking around, then making changes, in fast bursts with pauses |
| Pooled key | One AI gateway key is used from several new networks |
| Name tags | Attack tools that label their own work, such as `pentest-i041` |

**2. Two must agree.** A trap being touched raises an alarm on its own. Anything else needs two signals on the same session. One signal alone is only a lead to look into.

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

To rebuild every number and chart from scratch (about seven minutes, needs git):

```shell
python reproduce.py
```

To check your own CloudTrail file:

```shell
canarypulse detect my-cloudtrail.json --history earlier-trail.json --out .local/review
```

More commands: `canarypulse --help`.

## How it was checked

- **Tests.** 44 automated tests cover the signals, the response rules and the data generator.
- **Splunk.** Every query was run in a real Splunk container and gave the same rows as the SQL version. A broken copy of each query was correctly rejected. [How to run it](docs/splunk-parity.md) · [Saved result](eval/results/parity.json)
- **Fair scoring.** The test data never tells a signal the answer. Attacks and normal jobs are built from the same list of real AWS call names, and a test enforces this.
- **Repeatable.** Running the full test twice gives the same numbers.
- **Response rules.** Random inputs are thrown at the policy to confirm it never auto-locks a protected account. Four incomplete response plans are each shown to leave the attacker a way in. Install OPA 1.23.0 and Regal 0.43.0, then run `python scripts/check_policy.py`.
- **Traps.** `python scripts/check_bait.py` confirms the fake keys look real to two common secret scanners. [Trap setup, including a real AWS option](docs/deployment-notes.md)
- **Agent timing.** A local model ran a small agent loop against the decoy. [Measured gaps](eval/results/local-model-gaps.png)

## More detail

- [Test method](eval/README.md)
- [Threat model](docs/threat-model.md)
- [Log sources and timing](docs/data-sources.md)
- [Response rules](docs/containment.md)
- [Sources for outside claims](docs/claims-and-sources.md)
- [What was run and when](docs/spec-checkpoints.md)
- [Example case file](eval/results/example-case/case.md)
