import json

import duckdb

from canarypulse import ROOT
from canarypulse.detect.engine import cases, config
from eval.run_eval import prepare_snapshots


def test_late_evidence_is_invisible_until_delivery():
    events, _ = cases("correlation")
    events = [e for e in events if e.actor == "combined"]
    for e in events:
        e.ingest_time = e.event_time
    events[-1].ingest_time += 600000
    with duckdb.connect() as db:
        prepare_snapshots(db, events, config(), True)
        before = db.execute(
            "SELECT max(services) FROM features_all WHERE tick<?", [events[-1].ingest_time]
        ).fetchone()[0]
        assert before == 2
        assert db.execute("SELECT max(services) FROM features_all").fetchone()[0] == 3


def test_full_results_meet_declared_gates():
    report = json.loads((ROOT / "eval/results/evaluation.json").read_text())
    assert report["mode"] == "full" and not set(report["held_seeds"]) & set(report["tune_seeds"])
    assert report["held_incidents"] >= 200
    assert 2_000_000 <= report["benign_events"] <= 5_000_000
    assert all(report["gates"].values()), report["gates"]
