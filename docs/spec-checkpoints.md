# Acceptance checkpoints

| Phase | Reproduction | Evidence |
| --- | --- | --- |
| 0 · Scope and claims | Inspect the threat model, source clocks, claims ledger and references. | [Claims and sources](claims-and-sources.md) |
| 1 · Normalize and compare | Run `python -m eval.naive_baseline` and the role-normalization tests. | [Benign-only reference rule](../eval/results/phase1-baseline.json) |
| 2 · Execute SPL | Run the Ubuntu parity workflow or `python scripts/parity.py --negative-control`. Index normalized fixtures and compare REST export rows to DuckDB. | [Sorted row comparisons](../eval/results/parity.json) |
| 3 · Detectors | The detector folders and the two correlation folders each contain an ADS, SQL, SPL and labeled positive/negative fixtures. | [Detections](../detections/) |
| 4 · Sensors | Run the default decoy demo. The scripted client obtains an inert credential from MCP and uses it on endpoint-pinned local AWS and gateway paths. The local model only chooses status tools. | [Measured sensor trace](../eval/results/local-sensor.json) · [Model trace](../eval/results/local-model.json) · [Live deployment module](live-canary/main.tf) |
| 5 · Evaluation | Run `python reproduce.py`. Ten tuning seeds select versioned thresholds. Ten held-out seeds provide incident recall, action counts, ablations and three stratified curves. | [Operating results](../eval/results/summary.md) · [Incident outcomes](../eval/results/held-incidents.json) · [Session outcomes](../eval/results/held-sessions.json) · [Public traces](../eval/results/public.json) |
| 6 · Response | Run the Hypothesis tests, graph negative controls and `python scripts/check_policy.py`. The dry run models separate human authorization for protected actions. | [OPA checks](../eval/results/policy.json) · [Graph witnesses](../eval/results/verification.json) |
| 7 · Handoff | Inspect the evidence-linked Markdown/JSON case and play the one-minute recording. Reproduce the headline table in a clean checkout. | [Case](../eval/results/example-case/case.md) · [Recording](demo.mp4) |

## Status after the third 4 December revision

This revision added long-lived shared keys to the benchmark, changed the daily view (calendar day per credential, hourly re-run, unfamiliar networks linked to other new activity), replaced the fixed 120 ms delay with a bounded escalating tarpit, lengthened the agent-loop client and added Splunk searches that read raw CloudTrail. The Python suite (56 tests), the DuckDB fixtures and the full evaluation on held-out seeds 50–59 were executed after the change. An earlier run on seeds 40–49 failed the false-page gate and is recorded in [the evaluation protocol](../eval/README.md).

- **Splunk parity: needs a re-run.** `eval/results/parity.json` records a passing run of all ten searches on Splunk 10.0.1 from before this revision. The shared session query and the `slow_correlation` search changed afterwards, so that record no longer describes the current SPL. Run `python scripts/parity.py --negative-control --raw --out eval/results/parity.json` and commit the result.
- **Raw CloudTrail searches: not yet executed in Splunk.** detections/cloudtrail.spl and the lookup files are checked by the same command through `--raw`. The Python side of that check (importer, history export, expected alerts on the raw fixture) runs in the test suite and passes.
- **Tarpit measurement: done, in a Linux container.** `eval/results/local-sensor.json` holds a control run and a held run of the scripted client.
- **Local model trace: short run only.** `eval/results/local-model.json` was recorded on 4 December 2026 with the agent-loop client and qwen3.8:27b on a local Ollama server. The model took three turns and made four tool calls. Calls issued in the same turn arrived under 1 ms apart, the gap between turns was about 0.5 s, and the first gap of about 17 s is model load. A longer run is `python -m canarypulse.deception.llm_client --model <name> --polls 25 --rounds 40 --out eval/results/local-model.json`.

## What was executed

The official Splunk image ran all seven searches in the Actions job on a local Ubuntu runner. The job passed. Reversing the canary predicate in an isolated checkout made the same job exit with code 1. Both runs are recorded with UTC timestamps and per-search results. The project owner selected local execution and kept the repository private on this machine. [Local workflow record](../eval/results/local-workflow.json)

The optional IAM module passed Terraform validation and a mock-provider apply test for the provisioned key, encrypted output configuration and registration. Real AWS delivery is an account-specific deployment check. The default suite and demos require no AWS account.

The specification assigns opposite decisions to an input that claims to be both a canary and a protected production role. Schema validation makes these distinct subject types. It rejects contradictory input and accepts every valid registered decoy regardless of unrelated metadata. The Python and OPA tests exercise both outcomes.
