# Reproduce the Splunk checkpoint

The record in eval/results/parity.json comes from a run on 4 December 2026 that covers all ten searches, including the 24-hour view. Re-run the command below after any change to a query or fixture.

Install Python 3.11+ and Docker with Linux containers. From the repository root run `python -m pip install -e ".[dev]"`. The harness uses a pinned official Splunk Enterprise image and a temporary instance. It binds the management API only to a random loopback port, generates an ephemeral password and removes its own volumes afterward.

After accepting the current [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html), set the two environment variables specified by the [image maintainers](https://github.com/splunk/docker-splunk). In PowerShell:

```powershell
$env:SPLUNK_START_ARGS='--accept-license'
$env:SPLUNK_GENERAL_TERMS='--accept-sgt-current-at-splunk-com'
python scripts/parity.py --negative-control
```

On Linux export the same variables. For GitHub Actions configure repository variables with those two names and values after accepting the terms. Each search indexes a unique normalized NDJSON fixture, waits for the expected row count and compares sorted actor/evidence pairs with DuckDB. Positive actor checks keep empty-equals-empty results from passing. The negative control executes a search modified to drop every result and requires the comparator to reject it. This exercises independent session aggregation and threshold logic in both engines. Historical enrichment is a shared upstream Python boundary.

Each detector contains an SPL or SQL template. To print runnable text, use the CLI query command. Splunk expects normalized JSON events of sourcetype _json. This sourcetype already extracts JSON fields. Additional spath extraction can create multivalue copies and change numeric predicate results. Evidence aggregation is fixture-scale; high-volume deployment needs its own Splunk search limits and capacity tests.


The Ubuntu workflow also runs locally with act. For a Docker Desktop environment, select an Ubuntu runner image with Docker Compose and pass the two license-acceptance repository variables as act variables. In a containerized runner the management request travels over HTTPS on the Splunk container's loopback interface. Both transports execute the same REST searches. A normal hosted job uploads its sorted comparison rows as an Actions artifact.

The local workflow ran twice against separate checkouts. The original run compared all seven queries and exited successfully. Inverting the canary predicate caused the same job to exit with code 1 and report `SPL evidence differs from SQL`. [Local execution record](../eval/results/local-workflow.json)
