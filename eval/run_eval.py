"""Replay independent cohorts in arrival order. Ground truth is joined only after scoring."""

import argparse
import bisect
import json
import math
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from random import Random
from statistics import median

import duckdb

from canarypulse import ROOT
from canarypulse.detect.engine import config, store_events
from canarypulse.ingest.loader import DAY, History
from eval.attacks.families import MACHINE_PACES, incident
from eval.benign.archetypes import WORKLOADS, benign_events, environment, warm_history
from eval.response import response_outcome

START = 1706745600000
SIGNALS = {
    "canary_tripwire": "trip",
    "novel_service_fanout": "fanout",
    "error_pivot_cadence": "pivot_hit",
    "machine_cadence_session": "cadence",
    "pooled_key_egress_abuse": "pooled",
    "self_label_fingerprint": "fingerprint",
    "unfamiliar_model_use": "model_hit",
    "sensitive_first_use": "sensitive_hit",
}
VOTES = list(SIGNALS.values())[1:]
# Signals that do not depend on speed. Two of them inside 24 hours page in the day view.
DAY_VOTES = ["fanout", "pooled", "fingerprint", "model_hit", "sensitive_hit"]
TUNE_SEEDS = list(range(0, 10))
# Retired held-out sets, never reported: seeds 10-19 were inspected while designing the day
# view and the network, model and sensitive-operation signals. Seeds 20-29 then showed 7 pages
# in 4,500 routine automation sessions, which led to the machine-paced-role rule.
RETIRED_SEEDS = list(range(10, 30))
HELD_SEEDS = list(range(30, 40))
NETWORKS = json.loads((ROOT / "eval/benign/networks.json").read_text())


def cohorts(seed, days, repeats):
    rng = Random(141 + seed)
    roles = environment(seed)
    history = History()
    warm_history(history, roles, START, DAY, rng)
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
            if metadata["kind"] == "incident":
                ordered = sorted(group, key=lambda e: (e.event_time, e.event_id))
                metadata["observed_context"] = [
                    (e.network, bool(e.warm and not e.novel)) for e in ordered
                ]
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
                role = rng.choice(roles[job.role_kind])
                if job.name == "new_pipeline":
                    role = replace(role, arn=f"{role.arn}-new-{day}-{rep}")
                group = list(benign_events(job, role, start, actor, rng))
                collect(group, dict(kind="benign", family=job.name, source=job.sensor))
        for k in range(2):
            index = day * 2 + k
            actor = f"s{seed}d{day}i{k}"
            start = cutoff + (6 + 8 * k) * 3600000 + rng.randrange(50000)
            group, bait, detail = incident(index, seed, start, actor, roles)
            collect(group, dict(kind="incident", family=detail["entry"], incident=actor, **detail))
            if bait:
                collect(
                    bait,
                    dict(
                        kind="incident",
                        family="bait",
                        incident=actor,
                        bait_record=True,
                        **{**detail, "source": "decoy"},
                    ),
                )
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
    anchor = "SELECT *, CASE WHEN stage IN"
    if anchor not in template:
        raise ValueError("sessions.sql changed; update the rate anchor")
    template = template.replace(
        anchor,
        """SELECT *,
      count(*) OVER (PARTITION BY actor,role_arn,sid ORDER BY event_time
        RANGE BETWEEN {rate_window_ms} PRECEDING AND CURRENT ROW) AS rate,
      CASE WHEN stage IN""",
    )
    template = template.replace(
        "string_agg(event_id,',' ORDER BY event_id) AS evidence", "max(rate) AS max_rate"
    )
    # Fit time cutoffs on the same visible prefix without rescanning the raw stream for each trial.
    aggregates = []
    for value in cfg["tuning_grid"]["owned_fast_ms"]:
        aggregates.append(
            f"count_if(gap BETWEEN 0 AND CASE WHEN sensor='cloudtrail' THEN {cfg['cloud_fast_ms']} ELSE {value} END) AS fast_{value}"
        )
    for value in cfg["tuning_grid"]["pause_ms"]:
        aggregates.append(f"count_if(gap BETWEEN {value} AND {cfg['idle_ms']}) AS pauses_{value}")
    for value in cfg["tuning_grid"]["pivot_ms"]:
        aggregates.append(
            f"count_if(previous_denied=1 AND previous_novel=1 AND gap BETWEEN 1 AND {value} AND (operation<>previous_operation OR arg_hash<>previous_args)) AS pivots_{value}"
        )
    template = template.replace(
        "max(rate) AS max_rate", ", ".join(["max(rate) AS max_rate", *aggregates])
    )
    suffix = """ SELECT * EXCLUDE(actor),
      split_part(actor,'@',1) AS actor, split_part(actor,'@',2)::BIGINT AS tick FROM features"""
    # The day view reuses the session logic with the idle split widened to 24 hours.
    for table, text in [
        ("features_all", template),
        ("features_day", template.replace("{idle_ms}", "{day_ms}")),
    ]:
        db.execute(
            (f"CREATE TABLE {table} AS " if first else f"INSERT INTO {table} ")
            + text.format_map(cfg)
            + suffix
        )


def truth_sessions(records, idle_ms):
    sessions = []
    for record in records:
        times = record["times"]
        boundaries = (
            [0]
            + [i for i in range(1, len(times)) if times[i] - times[i - 1] > idle_ms]
            + [len(times)]
        )
        for begin, end in zip(boundaries, boundaries[1:]):
            group = times[begin:end]
            measured = {}
            if "observed_context" in record:
                context = record["observed_context"][begin:end]
                measured = {
                    "observed_networks": len({n for n, _ in context if n}),
                    "observed_baseline_overlap": sum(familiar for _, familiar in context)
                    / len(context),
                }
            sessions.append(
                {
                    **{k: v for k, v in record.items() if k != "observed_context"},
                    **measured,
                    "start": group[0],
                    "end": group[-1],
                    "times": group,
                    "session_key": (record["actor"], group[0]),
                }
            )
    return sessions


def attach_truth(db, truth):
    # Only the scorer sees these intervals. first_event identifies which complete session
    # contains a visible fragment even when delayed events later renumber its SQL sid.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "windows.ndjson"
        with path.open("w", encoding="utf-8") as stream:
            for row in truth:
                stream.write(
                    json.dumps({key: row[key] for key in ("actor", "start", "end", "seed")}) + "\n"
                )
        db.execute(
            """CREATE TEMP TABLE truth_windows AS SELECT actor,start AS start_ms,"end" AS end_ms,seed
                   FROM read_json(?,format='newline_delimited',columns={actor:'VARCHAR',start:'BIGINT','end':'BIGINT',seed:'INTEGER'})""",
            [str(path)],
        )
    for source, scored in [("features_all", "scored_features"), ("features_day", "scored_day")]:
        db.execute(f"""CREATE TABLE {scored} AS
            SELECT f.*,t.start_ms,t.seed FROM {source} f JOIN truth_windows t
            ON f.actor=t.actor AND f.first_event BETWEEN t.start_ms AND t.end_ms""")
        counts = db.execute(
            f"SELECT (SELECT count(*) FROM {source}),(SELECT count(*) FROM {scored})"
        ).fetchone()
        if counts[0] != counts[1]:
            raise ValueError("A visible session failed unique ground-truth attribution")


def earliest(*ticks):
    seen = [t for t in ticks if t is not None]
    return min(seen) if seen else None


def score(db, cfg, seeds, all_rules=True):
    """First poll at which each rule fires, per truth session. Day-view hits are credited to
    the session that holds the first event of the 24-hour window."""
    chosen = ",".join(str(seed) for seed in seeds)

    def signals(table):
        tail = (ROOT / "detections/sessions.sql").read_text().split(", signals AS (")[1]
        tail = tail.replace("FROM features", f"FROM {table}").format_map(cfg)
        for field, setting in [
            ("fast", "owned_fast_ms"),
            ("pauses", "pause_ms"),
            ("pivots", "pivot_ms"),
        ]:
            tail = re.sub(r"\b" + field + r"\b", f"{field}_{cfg[setting]}", tail)
        return tail.rsplit(")", 1)[0] + f" WHERE seed IN ({chosen}))"

    def votes(fields):
        return "+".join(fields) + f">={cfg['agreement']}"

    def page(fields, trip=True):
        # Same severity rule as report/packet.py: a cold role or a session wholly inside a
        # registered change window is a medium-severity lead and does not page.
        behavior = f"({votes(fields)} AND warm=1 AND change_all=0)"
        return ("trip=1 OR " if trip else "") + behavior

    def first_hits(table, expressions):
        cols = ", ".join(
            f'min(tick) FILTER (WHERE {expr}) AS "{name}"' for name, expr in expressions.items()
        )
        sql = (
            "WITH signals AS ("
            + signals(table)
            + " SELECT actor,start_ms,"
            + cols
            + " FROM signals GROUP BY actor,start_ms"
        )
        return {
            (row[0], row[1]): dict(zip(expressions, row[2:])) for row in db.execute(sql).fetchall()
        }

    session = {"session_only": page(VOTES), "naive": f"max_rate>={cfg['rate_count']}"}
    day = {"day_only": page(DAY_VOTES, trip=False)}
    if all_rules:
        session.update(SIGNALS)
        session["any_session"] = "trip=1 OR " + votes(VOTES)
        day["any_day"] = votes(DAY_VOTES)
        session["naive_reference"] = f"max_rate>={cfg['reference_rate_count']}"
        for signal, field in SIGNALS.items():
            session["s_without_" + signal] = page(
                [v for v in VOTES if v != field], trip=field != "trip"
            )
            day["d_without_" + signal] = page([v for v in DAY_VOTES if v != field], trip=False)
    by_session = first_hits("scored_features", session)
    by_day = first_hits("scored_day", day)
    result = {}
    for key, row in by_session.items():
        wide = by_day.get(key, {})
        merged = {
            "combined": earliest(row["session_only"], wide.get("day_only")),
            "naive": row["naive"],
        }
        if all_rules:
            merged.update({name: row[name] for name in SIGNALS})
            merged["session_only"] = row["session_only"]
            merged["naive_reference"] = row["naive_reference"]
            merged["any_severity"] = earliest(row["any_session"], wide.get("any_day"))
            for signal in SIGNALS:
                merged["without_" + signal] = earliest(
                    row["s_without_" + signal], wide.get("d_without_" + signal)
                )
        result[key] = merged
    return result


def fit(db, cfg, train, seeds):
    grid = cfg["tuning_grid"]
    selected = {key: values[0] for key, values in grid.items()}
    trials = []

    def trial(params, rule):
        scores = score(db, cfg | params, seeds, all_rules=False)
        incidents = defaultdict(bool)
        for r in train:
            if r["kind"] == "incident":
                incidents[r["incident"]] |= scores[r["session_key"]][rule] is not None
        rate, fired, _ = daily_false_alerts(
            [r for r in train if r["kind"] == "benign"], scores, rule
        )
        return dict(
            thresholds=params.copy(),
            rule=rule,
            recall=sum(incidents.values()) / len(incidents),
            false_alerts=sum(fired.values()),
            rate=rate,
            protected_pages=sum(fired[name] for name in PROTECTED),
        )

    def rank(row):
        # Predeclared order: no pages on routine automation, then the false-page budget,
        # then incident recall, then fewer false pages.
        return (
            row["protected_pages"] == 0,
            row["rate"] <= cfg["gate_false_alerts_per_day"],
            row["recall"],
            -row["rate"],
        )

    for key, values in grid.items():
        tested = [trial(selected | {key: value}, "combined") for value in values]
        trials.extend(tested)
        selected[key] = max(tested, key=rank)["thresholds"][key]
    rates = [trial({"rate_count": value}, "naive") for value in cfg["rate_candidates"]]
    trials.extend(rates)
    selected["rate_count"] = max(rates, key=rank)["thresholds"]["rate_count"]
    return selected, trials


def wilson(hits, n, z=1.96):
    if not n:
        return [0.0, 1.0]
    p = hits / n
    width = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    center = (p + z * z / (2 * n)) / (1 + z * z / n)
    return [max(0, center - width), min(1, center + width)]


MIX = {w.name: w.per_day for w in WORKLOADS}
PROTECTED = ["terraform", "ci_oidc", "controller"]


def daily_false_alerts(benign, scores, rule):
    """Expected false alerts per day under the declared session mix in archetypes.py."""
    total = Counter(r["family"] for r in benign)
    fired = Counter(r["family"] for r in benign if scores[r["session_key"]][rule] is not None)
    # fsum gives the same correctly rounded total on every Python version. Plain sum() changed
    # its float behavior in Python 3.12, which made results differ in the last digit.
    rate = math.fsum(MIX[name] * fired[name] / total[name] for name in total)
    return rate, fired, total


def metrics(truth, scores, rule, exposure):
    inc = [r for r in truth if r["kind"] == "incident"]
    ben = [r for r in truth if r["kind"] == "benign"]
    hits = sum(scores[r["session_key"]][rule] is not None for r in inc)
    weighted, fp, sessions_by_family = daily_false_alerts(ben, scores, rule)
    n = len(inc)
    p = hits / n
    z = 1.96
    width = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    center = (p + z * z / (2 * n)) / (1 + z * z / n)
    delay = defaultdict(list)
    completed = []
    for r in inc:
        at = scores[r["session_key"]][rule]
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
        false_alerts_per_day=weighted,
        false_alerts_per_oversampled_day=sum(fp.values()) / exposure,
        false_by_family={w.name: fp[w.name] for w in WORKLOADS},
        benign_sessions_by_family={w.name: sessions_by_family[w.name] for w in WORKLOADS},
        detection_seconds={
            source: stats(delay[source]) for source in ["cloudtrail", "decoy", "gateway"]
        },
        actions_before_detection=stats(completed),
    )


def run(out, quick=False, scale=None):
    out.mkdir(parents=True, exist_ok=True)
    cfg = config()
    tune_seeds, held_seeds, days, repeats = scale or (
        (TUNE_SEEDS[:2], HELD_SEEDS[:2], 3, 1) if quick else (TUNE_SEEDS, HELD_SEEDS, 30, 5)
    )
    all_seeds = [*tune_seeds, *held_seeds]
    truth = []
    with (
        tempfile.TemporaryDirectory() as tmp,
        duckdb.connect(str(Path(tmp) / "replay.duckdb")) as db,
    ):
        db.execute("SET threads=3")
        count = 0
        first = True
        for position, seed in enumerate(all_seeds):
            batch = []
            for day, (events, records) in enumerate(cohorts(seed, days, repeats)):
                count += len(events)
                truth.extend(records)
                batch.extend(events)
                if (day + 1) % 5 == 0 or day == days - 1:
                    prepare_snapshots(db, batch, cfg, first=first)
                    first = False
                    batch = []
            print(f"Prepared account {position + 1}/{len(all_seeds)}: {count:,} events", flush=True)
        split_truth = truth_sessions(truth, cfg["idle_ms"])
        attach_truth(db, split_truth)
        tune = [r for r in split_truth if r["seed"] in tune_seeds]
        held = [r for r in split_truth if r["seed"] in held_seeds]
        chosen, trials = fit(db, cfg, tune, tune_seeds)
        selected = cfg | chosen
        scores = score(db, selected, held_seeds)
    by_rule = {
        name: metrics(held, scores, name, len(held_seeds) * days)
        for name in next(iter(scores.values()))
    }
    sessions = []
    incident_ticks = defaultdict(list)
    for r in held:
        if r["kind"] != "incident":
            continue
        ticks = scores[r["session_key"]]
        incident_ticks[r["incident"]].append(ticks)
        sessions.append(
            {
                **{k: v for k, v in r.items() if k not in ("times", "session_key")},
                "actions": len(r["times"]),
                "detected": {k: v for k, v in ticks.items() if not k.startswith("without_")},
            }
        )
    incidents = []
    for r in truth:
        if r["seed"] not in held_seeds or r["kind"] != "incident" or r.get("bait_record"):
            continue
        rows = incident_ticks[r["incident"]]
        ticks = {
            key: min((row[key] for row in rows if row[key] is not None), default=None)
            for key in rows[0]
        }
        at = ticks["combined"]
        outcome = response_outcome(r, at, cfg)
        context = r["observed_context"]
        incidents.append(
            {
                **{k: v for k, v in r.items() if k not in ("times", "observed_context")},
                "actions": len(r["times"]),
                "sessions": len(rows),
                "observed_networks": len({n for n, _ in context if n}),
                "observed_baseline_overlap": sum(f for _, f in context) / len(context),
                "detected": ticks,
                "delay_seconds": (at - r["start"]) / 1000 if at is not None else None,
                "actions_before_detection": bisect.bisect_right(r["times"], at)
                if at is not None
                else len(r["times"]),
                **outcome,
            }
        )
    rules = [k for k in incidents[0]["detected"]]
    machine = [r for r in incidents if r["pace"] in MACHINE_PACES]
    medium = [r for r in incidents if r["pace"] in (5, 15)]
    slow = [r for r in incidents if r["pace"] not in MACHINE_PACES and r["pace"] >= 60]

    def share(rows, rule):
        hits = sum(r["detected"][rule] is not None for r in rows)
        return dict(
            hits=hits,
            total=len(rows),
            recall=hits / len(rows) if rows else None,
            ci95=wilson(hits, len(rows)),
        )

    def split_by(field, rows=None):
        rows = incidents if rows is None else rows
        return {
            str(value): share([r for r in rows if r[field] == value], "combined")
            for value in sorted({r[field] for r in rows}, key=str)
        }

    hidden = [r for r in incidents if not r["label"] and not r["bait_touched"]]
    by_incident = dict(
        all={rule: share(incidents, rule) for rule in rules},
        machine_pace={rule: share(machine, rule) for rule in rules},
        medium_pace={rule: share(medium, rule) for rule in rules},
        slow_pace={rule: share(slow, rule) for rule in rules},
        by_pace=split_by("pace"),
        by_entry=split_by("entry"),
        by_adaptive=split_by("adaptive"),
        by_inside=split_by("inside"),
        no_label_no_bait=share(hidden, "combined") if hidden else None,
        machine_no_label_no_bait=share(
            [r for r in hidden if r["pace"] in MACHINE_PACES], "combined"
        ),
        bait_touched=sum(r["bait_touched"] for r in incidents),
        labelled=sum(r["label"] for r in incidents),
    )
    machine_recall = by_incident["machine_pace"]["combined"]["recall"] if machine else None
    result = dict(
        mode="quick" if quick else "full",
        events=count,
        benign_events=sum(len(r["times"]) for r in truth if r["kind"] == "benign"),
        tune_seeds=list(tune_seeds),
        held_seeds=list(held_seeds),
        days_per_seed=days,
        held_benign_sessions=sum(r["kind"] == "benign" for r in held),
        held_incidents=len(incidents),
        threshold_trials=trials,
        selected=chosen,
        held_sessions=len(sessions),
        held_incident_hits=sum(r["detected"]["combined"] is not None for r in incidents),
        response_status=dict(Counter(r["response_status"] for r in incidents)),
        metrics=by_rule,
        incidents=by_incident,
        machine_recall=machine_recall,
        machine_incidents=len(machine),
        gates=dict(
            machine=machine_recall is not None and machine_recall >= cfg["gate_machine_recall"],
            benign_rate=by_rule["combined"]["false_alerts_per_day"]
            <= cfg["gate_false_alerts_per_day"],
            protected_jobs=sum(by_rule["combined"]["false_by_family"][w] for w in PROTECTED)
            <= cfg["gate_protected_page_rate"]
            * sum(by_rule["combined"]["benign_sessions_by_family"][w] for w in PROTECTED),
        ),
    )
    for name, obj in [
        ("evaluation.json", result),
        ("held-incidents.json", incidents),
        ("held-sessions.json", sessions),
    ]:
        (out / name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", type=Path, default=ROOT / "eval/results")
    args = p.parse_args()
    print(run(args.out, args.quick)["gates"])
