# CanaryPulse

Terraform, CI jobs and suspicious credential use can all move at machine speed. CanaryPulse tests whether role history, request patterns and registered canaries help an analyst distinguish them.

<!-- results:start -->

| Rule | Held-out session recall (95% Wilson interval) | False alerts/day | CloudTrail median | Decoy median | Gateway median |
| --- | --- | ---: | ---: | ---: | ---: |
| Combined | 358/4325 (8.3%, 7.5%–9.1%) | 0.29 | 344.0 s | 2.6 s | 32.9 s |
| Rate only (tuned) | 0/4325 (0.0%, 0.0%–0.1%) | 0.00 | — | — | — |
| Rate only (55/min reference) | 0/4325 (0.0%, 0.0%–0.1%) | 39.96 | — | — | — |

The replay used 2,301,774 events across twenty 30-day environments. The ten held-out seeds contained 4,325 incident sessions in 600 incidents and 15,000 benign sessions. The combined detector identified 358 incidents at least once. The latency columns include delivery and polling delay for detected sessions.

<!-- results:end -->

![Held-out recall by nominal gap](eval/results/recall-by-delay.png)

[Watch the one-minute terminal demo](docs/demo.mp4) · [Terminal recording](docs/demo.cast) · [Ablation and false alerts by workload](eval/results/summary.md)

**Limits**
- A changed Terraform module can page. The workload breakdown reports how often.
- The three public CloudTrail traces contain 161 events and have no matching local canary registry or 30-day role history. See the external-data report for detector coverage.
- Response and approval times in the benchmark are simulated. The timing trace from the loopback MCP server is measured.
- The detector identifies credential behavior. Attribution to an autonomous agent needs independent evidence.

## Run it

With Python 3.11 or newer installed, run this command from the checkout. It creates a local virtual environment, generates the benchmark, refreshes the tables and figures, and fetches checksum-pinned public examples. The saved benign model trace is reused so an Ollama installation is optional for reproduction.

```shell
python reproduce.py
```

For an installed editable checkout:

```shell
python -m pip install -e ".[dev]"
canarypulse demo --out .local/case
canarypulse demo --case ci
canarypulse verify tests/fixtures/ci-graph.json tests/fixtures/ci-proposal.json
canarypulse query novel_service_fanout spl
canarypulse detect my-cloudtrail.json --history earlier-trail.json --out .local/review
canarypulse reproduce --quick
python -m pytest -q
```

To observe new local requests, run `canarypulse serve --events .local/sensor.ndjson` in one terminal. Point a test client at the printed loopback endpoint. Run `canarypulse detect .local/sensor.ndjson --format normalized` in a second terminal to review the event journal.

The sensor demo starts and stops its own loopback endpoint. The other demo cases are developer, CI and gateway. The detect command reads a CloudTrail Records envelope, an array or NDJSON. For normalized input, use `--format normalized --as-of EPOCH_MILLISECONDS` to restrict evidence to events already delivered. With CloudTrail source files, missing historical arrival time precludes latency measurement. Supply `--inventory` with trusted `canary_ids` and `change_roles` arrays to register owned keys or lower alert severity during approved changes.

## What runs where

- **Detection.** The editable query templates live in detections/. Historical context is keyed to the role, sessions to the credential, with a five-minute idle split. A registered tripwire or two signal families can produce an alert. The case packet returns evidence IDs.
- **Validation.** The official Splunk container ran all six detector searches and the correlation search against DuckDB fixtures. Every deliberate dropped-result mutation failed comparison. The local run used Splunk 10.0.1. The repository includes a GitHub Actions parity job. [Run the harness](docs/splunk-parity.md).
- **Evaluation.** Ten seeds tune thresholds and ten independent seeds score them. The benchmark records per-incident evidence availability, detection time and action counts before detection and simulated containment. [Protocol](eval/README.md) · [Held-out JSON](eval/results/evaluation.json) · [External trace results](eval/results/public.json) · [Network count](eval/results/recall-by-networks.png) · [Baseline overlap](eval/results/recall-by-overlap.png).
- **Deception.** The local MCP sensor and endpoint-pinned AWS/gateway demo use inert identifiers. An optional monitored-account deployment recipe lives in docs/live-canary/. The benign local model only chooses read-only status tools. The scripted demo also presents the endpoint-pinned credential to local STS and gateway endpoints. [Modes](docs/deployment-notes.md) · [Observed timing](eval/results/local-model-gaps.png).
- **Response.** The policy returns explicit rule IDs and reasons. The schema distinguishes a registered decoy from a protected identity. Malformed requests block. The graph verifier reports a witness path when an incomplete plan leaves a resource reachable. The demo counts two interrupted jobs under the hypothetical owner-approved shared-role revocation. Actions stay in dry run. [Policy and graph](docs/containment.md).
- **Scope and evidence.** [Threat model](docs/threat-model.md) · [Telemetry fields](docs/data-sources.md) · [Claims ledger](docs/claims-and-sources.md).

[Specification checkpoints and execution scope](docs/spec-checkpoints.md)

## Local validation

The Python suite covers role normalization, event visibility, detector fixtures, canary handling, property-based policy tests, evidence packets, held-out gates and four verifier negative controls. Install OPA 1.23.0 and Regal 0.43.0 to run `python scripts/check_policy.py`. Use `python scripts/check_bait.py` to test generated identifiers against two pinned scanner patterns. Re-record the local model with `python -m canarypulse.deception.llm_client --model MODEL --out eval/results/local-model.json` while Ollama is serving. Timing varies with the machine and model state.

A local build can exercise every query engine without publishing the repository. Hosted Actions and live-account canaries require their own environment.

Verification records include [Splunk row comparisons](eval/results/parity.json), [OPA results](eval/results/policy.json), and an [example evidence packet](eval/results/example-case/case.json).
