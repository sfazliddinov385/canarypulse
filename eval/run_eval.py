"""Replay independent cohorts in arrival order. Ground truth is joined only after scoring."""

import argparse
import bisect
import json
import math
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
from statistics import median

import duckdb

from canarypulse import ROOT
from canarypulse.detect.engine import config, store_events
from canarypulse.ingest.loader import DAY, History
from eval.attacks.families import incident
from eval.benign.archetypes import WORKLOADS, benign_events

START = 1706745600000
SIGNALS = {
    "canary_tripwire": "trip",
    "novel_service_fanout": "fanout",
    "error_pivot_cadence": "pivot_hit",
    "machine_cadence_session": "cadence",
    "pooled_key_egress_abuse": "pooled",
    "self_label_fingerprint": "fingerprint",
}
VOTES = list(SIGNALS.values())[1:]
NETWORKS = json.loads((ROOT / "eval/benign/networks.json").read_text())


def cohorts(seed, days, repeats):
    rng = Random(141 + seed)
    history = History()
    for day in range(-30, 0):
        for job in WORKLOADS:
            if job.name != "new_pipeline":
                for event in benign_events(job, START + day * DAY, "history", rng, count=10):
                    history.observe(event)
    pending = []
    for day in range(days):
        cutoff = START + day * DAY
        future = []
        for event in pending:
            if event.ingest_time < cutoff:
                history.observe(event)
            else:
                future.append(event)
        pending = future
        events, truth = [], []

        def collect(group, metadata):
            for e in group:
                e.network = NETWORKS.get(e.source_ip, "")
                history.enrich(e, cutoff)
            events.extend(group)
            times = sorted(e.event_time for e in group)
            truth.append(
                dict(
                    actor=group[0].actor,
                    seed=seed,
                    day=day,
                    start=times[0],
                    times=times,
                    **metadata,
                )
            )

        for j, job in enumerate(WORKLOADS):
            for rep in range(repeats):
                actor = f"s{seed}d{day}w{j}r{rep}"
                start = (
                    cutoff
                    + int((rep + 0.15) * DAY / (repeats + 1))
                    + j * 60000
                    + rng.randrange(20000)
                )
                group = list(benign_events(job, start, actor, rng))
                for i, e in enumerate(group):
                    if job.name == "new_pipeline":
                        e.role_arn += f"-{day}-{rep}"
                    elif job.name == "terraform_new_module" and rep == 0 and i % 4 == 0:
                        e.service, e.api = "new-service-" + str(i % 3), "ReadModule" + str(day)
                    elif job.name == "region_failover":
                        e.source_ip = "192.0.2.13"
                collect(group, dict(kind="benign", family=job.name, source="cloudtrail"))
        for k in range(2):
            index = day * 2 + k
            entry = (index + seed) % 4
            job = WORKLOADS[1 if entry == 2 else 0]
            actor = f"s{seed}d{day}i{k}"
            start = cutoff + (6 + 8 * k) * 3600000 + rng.randrange(50000)
            group, detail = incident(
                index, seed, start, actor, "arn:aws:iam::000000000000:role/" + job.name, job.calls
            )
            collect(group, dict(kind="incident", family=detail["entry"], **detail))
        pending.extend(events)
        yield events, truth


def prepare_snapshots(db, events, cfg, first):
    store_events(db, events)
    # Duplicate only at polling instants when at least one new event arrived for that actor.
    db.execute(f"""CREATE OR REPLACE TEMP TABLE observations AS
        WITH arrivals AS (
          SELECT *, CASE WHEN sensor='cloudtrail' THEN {cfg["poll_ms"]} ELSE {cfg["owned_poll_ms"]} END AS step
          FROM events
        ), ticks AS (SELECT DISTINCT actor, ((ingest_time+step-1)//step)*step AS tick FROM arrivals)
        SELECT a.* EXCLUDE(actor), a.actor || '@' || t.tick AS actor
        FROM arrivals a JOIN ticks t ON a.actor=t.actor AND a.ingest_time<=t.tick""")
    template = (ROOT / "detections/sessions.sql").read_text().split(", signals AS (")[0]
    template = template.replace("FROM events WINDOW", "FROM observations WINDOW")
    # Exclude presentation strings and calculate a rolling rate over the same visible prefix.
    template = template.replace(
        "SELECT *,min(CASE WHEN stage='enumeration'",
        """SELECT *,
      count(*) OVER (PARTITION BY actor,role_arn,sid ORDER BY event_time
        RANGE BETWEEN {rate_window_ms} PRECEDING AND CURRENT ROW) AS rate,
      min(CASE WHEN stage='enumeration'""",
    )
    template = template.replace(
        "string_agg(event_id,',' ORDER BY event_id) AS evidence", "max(rate) AS max_rate"
    )
    statement = (
        template.format_map(cfg)
        + """ SELECT * EXCLUDE(actor),
      split_part(actor,'@',1) AS actor, split_part(actor,'@',2)::BIGINT AS tick FROM features"""
    )
    db.execute(
        ("CREATE TABLE features_all AS " if first else "INSERT INTO features_all ") + statement
    )


def score(db, cfg, seed_min, seed_max):
    tail = (ROOT / "detections/sessions.sql").read_text().split(", signals AS (")[1]
    tail = tail.replace("FROM features", "FROM features_all").format_map(cfg)
    tail = (
        tail.rsplit(")", 1)[0]
        + f" WHERE CAST(regexp_extract(actor,'^s([0-9]+)',1) AS INT) BETWEEN {seed_min} AND {seed_max})"
    )
    expressions = dict(SIGNALS)
    expressions["combined"] = "trip=1 OR " + "+".join(VOTES) + ">=2"
    expressions["naive"] = f"max_rate>={cfg['rate_count']}"
    for signal, field in SIGNALS.items():
        others = [v for v in VOTES if v != field]
        expressions["without_" + signal] = (
            ("" if field == "trip" else "trip=1 OR ") + "+".join(others) + ">=2"
        )
    cols = ", ".join(
        f'min(tick) FILTER (WHERE {expr}) AS "{name}"' for name, expr in expressions.items()
    )
    sql = "WITH signals AS (" + tail + " SELECT actor," + cols + " FROM signals GROUP BY actor"
    return {row[0]: dict(zip(expressions, row[1:])) for row in db.execute(sql).fetchall()}


def metrics(truth, scores, rule, exposure):
    inc = [r for r in truth if r["kind"] == "incident"]
    ben = [r for r in truth if r["kind"] == "benign"]
    hits = sum(scores[r["actor"]][rule] is not None for r in inc)
    fp = Counter(r["family"] for r in ben if scores[r["actor"]][rule] is not None)
    n = len(inc)
    p = hits / n
    z = 1.96
    width = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    center = (p + z * z / (2 * n)) / (1 + z * z / n)
    delay = defaultdict(list)
    completed = []
    for r in inc:
        at = scores[r["actor"]][rule]
        if at is not None:
            delay[r["source"]].append((at - r["start"]) / 1000)
            completed.append(bisect.bisect_right(r["times"], at))

    def stats(values):
        s = sorted(values)
        return (
            dict(n=len(s), median=median(s), p95=s[math.ceil(0.95 * len(s)) - 1])
            if s
            else dict(n=0, median=None, p95=None)
        )

    return dict(
        hits=hits,
        total=n,
        recall=p,
        ci95=[max(0, center - width), min(1, center + width)],
        false_alerts=sum(fp.values()),
        false_alerts_per_day=sum(fp.values()) / exposure,
        false_by_family={w.name: fp[w.name] for w in WORKLOADS},
        detection_seconds={
            source: stats(delay[source]) for source in ["cloudtrail", "decoy", "gateway"]
        },
        actions_before_detection=stats(completed),
    )


def run(out, quick=False):
    out.mkdir(parents=True, exist_ok=True)
    cfg = config()
    seeds, days, repeats = (4, 3, 1) if quick else (20, 30, 5)
    split = seeds // 2
    truth = []
    with (
        tempfile.TemporaryDirectory() as tmp,
        duckdb.connect(str(Path(tmp) / "replay.duckdb")) as db,
    ):
        db.execute("SET threads=3")
        count = 0
        for seed in range(seeds):
            batch = []
            for day, (events, records) in enumerate(cohorts(seed, days, repeats)):
                count += len(events)
                truth.extend(records)
                batch.extend(events)
                if (day + 1) % 5 == 0 or day == days - 1:
                    prepare_snapshots(db, batch, cfg, first=seed == 0 and day == min(4, days - 1))
                    batch = []
            print(f"Prepared cohort {seed + 1}/{seeds}: {count:,} events", flush=True)
        tune = [r for r in truth if r["seed"] < split]
        held = [r for r in truth if r["seed"] >= split]
        trials = []
        for overrides in cfg["tuning_candidates"]:
            scores = score(db, cfg | overrides, 0, split - 1)
            result = metrics(tune, scores, "combined", split * days)
            trials.append(
                dict(
                    thresholds=overrides,
                    recall=result["recall"],
                    false_alerts=result["false_alerts"],
                    rate=result["false_alerts_per_day"],
                )
            )
        best = max(
            trials,
            key=lambda r: (r["rate"] <= cfg["gate_false_alerts_per_day"], r["recall"], -r["rate"]),
        )
        selected = cfg | best["thresholds"]
        scores = score(db, selected, split, seeds - 1)
    by_rule = {
        name: metrics(held, scores, name, (seeds - split) * days)
        for name in next(iter(scores.values()))
    }
    incidents = []
    for r in held:
        if r["kind"] != "incident":
            continue
        ticks = scores[r["actor"]]
        at = ticks["combined"]
        # Only registered canaries have an automatic response time in this benchmark.
        containment = at + 5000 if at is not None and r["entry"] == "canary" else None
        incidents.append(
            {
                **{k: v for k, v in r.items() if k != "times"},
                "actions": len(r["times"]),
                "detected": {k: v for k, v in ticks.items() if not k.startswith("without_")},
                "actions_before_detection": bisect.bisect_right(r["times"], at)
                if at is not None
                else None,
                "simulated_containment_time": containment,
                "actions_before_containment": bisect.bisect_right(r["times"], containment)
                if containment is not None
                else None,
            }
        )
    machine = [r for r in incidents if r["pace"] == "published" or r["pace"] in (0.1, 0.5, 2)]
    machine_recall = (
        sum(r["detected"]["combined"] is not None for r in machine) / len(machine)
        if machine
        else None
    )
    result = dict(
        mode="quick" if quick else "full",
        events=count,
        benign_events=sum(len(r["times"]) for r in truth if r["kind"] == "benign"),
        tune_seeds=list(range(split)),
        held_seeds=list(range(split, seeds)),
        days_per_seed=days,
        held_benign_sessions=sum(r["kind"] == "benign" for r in held),
        held_incidents=len(incidents),
        threshold_trials=trials,
        selected=best["thresholds"],
        metrics=by_rule,
        machine_recall=machine_recall,
        machine_sessions=len(machine),
        gates=dict(
            machine=machine_recall is not None and machine_recall >= cfg["gate_machine_recall"],
            benign_rate=by_rule["combined"]["false_alerts_per_day"]
            <= cfg["gate_false_alerts_per_day"],
            protected_jobs=all(
                by_rule["combined"]["false_by_family"][w] == 0
                for w in ["terraform", "ci_oidc", "controller"]
            ),
        ),
    )
    for name, obj in [("evaluation.json", result), ("held-incidents.json", incidents)]:
        (out / name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", type=Path, default=ROOT / "eval/results")
    args = p.parse_args()
    print(run(args.out, args.quick)["gates"])
