# Reproduce the Splunk checkpoint

Install Python 3.11+ and Docker with Linux containers. From the repository root run `python -m pip install -e ".[dev]"`. The harness uses a pinned official Splunk Enterprise image and a temporary instance. It binds the management API only to a random loopback port, generates an ephemeral password and removes its own volumes afterward.

After accepting the current [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html), set the two environment variables specified by the [image maintainers](https://github.com/splunk/docker-splunk). In PowerShell:

```powershell
$env:SPLUNK_START_ARGS='--accept-license'
$env:SPLUNK_GENERAL_TERMS='--accept-sgt-current-at-splunk-com'
python scripts/parity.py --negative-control
```

On Linux export the same variables. For GitHub Actions configure repository variables with those two names and values after accepting the terms. Each search indexes a unique normalized NDJSON fixture, waits for the expected row count and compares sorted actor/evidence pairs with DuckDB. Positive actor checks keep empty-equals-empty results from passing. The negative control executes a search modified to drop every result and requires the comparator to reject it. This exercises independent session aggregation and threshold logic in both engines. Historical enrichment is a shared upstream Python boundary.

Each detector contains an SPL or SQL template. To print runnable text, use the CLI query command. Splunk expects normalized JSON events of sourcetype _json. This sourcetype already extracts JSON fields. Additional spath extraction can create multivalue copies and change numeric predicate results. Evidence aggregation is fixture-scale; high-volume deployment needs its own Splunk search limits and capacity tests.
