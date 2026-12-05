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
| CanaryPulse (all rules together) | 206 of 238 (87%) | 204 of 242 (84%) | 518 of 600 (86%) | 0.7 |
| Simple rate limit, best setting | 181 of 238 (76%) | 0 of 242 (0%) | 181 of 600 (30%) | 85.2 |
| Simple rate limit, 55 calls a minute | 11 of 238 (5%) | 0 of 242 (0%) | 11 of 600 (2%) | 60.0 |

These numbers come from a test on 7.0 million made-up log events across 20 pretend cloud accounts, 30 days each. The rules were tuned on 10 accounts and scored on 10 others that were never used for tuning, which held 600 planted attacks and 19,590 normal sessions. A fast attack leaves 2 seconds or less between actions, or copies the timing AWS published for a real case. A slow attack waits a minute or more between actions. False alarms per day assumes the daily workload of a small company. For attacks seen in CloudTrail, the typical time to an alert is 7 min, most of which is AWS delivering its logs.

<!-- results:end -->

![Share of attacks caught, by time between actions](eval/results/recall-by-delay.png)

**How to read this**

- CanaryPulse catches about 86 of every 100 attacks, fast or slow, and raises less than one false alarm a day.
- A rate limit catches about three quarters of fast attacks and none of the slow ones. It also raises about 85 false alarms a day. No team can work with that.
- Slow attacks are caught because the project also looks at each credential over a full day, using signals that do not depend on speed.

[Full results](eval/results/summary.md) · [One-minute demo video](docs/demo.mp4) · [Terminal recording](docs/demo.cast)

## What it does not do

- All attack numbers come from made-up data. The rules for making that data are in the [test method](eval/README.md).
- About 14 of every 100 attacks get through. Most of them use only the stolen account's normal calls and leave no name tag.
- When the attacker works from inside the victim's own network, it catches 127 of 167. From outside it catches more.
- Stolen AI gateway keys are the weakest case: 161 of 200 caught.
- Some normal work sets it off. A team shipping a new feature without telling anyone raised an alarm in 402 of 1500 sessions. An engineer fixing a permission problem did so in 280 of 1514.
- The test gives every session its own key. A real key shared all day by its owner and an attacker is not tested, so the daily view may raise more false alarms in real use.
- On [one hour of real logs](eval/results/public.json) the rate limit fired on a real Terraform account. Most CanaryPulse rules could not run there, because they need 30 days of history.
- The Splunk check uses small test files, not a full log index.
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

**The daily view.** Signals are checked twice: inside short sessions, and across a full 24 hours for each credential. A patient attacker who waits an hour between steps is caught by the daily check.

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

- **Tests.** 49 automated tests cover the signals, the response rules and the data generator.
- **Splunk.** All ten queries were run in a real Splunk container and gave the same rows as the SQL version. A broken copy of each query was correctly rejected. [How to run it](docs/splunk-parity.md) · [Saved result](eval/results/parity.json)
- **Fair scoring.** The test data never tells a signal the answer. Attacks and normal jobs are built from the same list of real AWS call names, and a test enforces this. The final numbers come from 10 accounts that were never looked at while the rules were being designed. Two earlier sets were looked at and thrown out. [Details](eval/README.md)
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
