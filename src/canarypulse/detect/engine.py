import json
import tempfile
from pathlib import Path

import duckdb
import yaml

from canarypulse import ROOT
from canarypulse.ingest.models import Event


def config():
    return yaml.safe_load((ROOT / "detections/thresholds.yml").read_text())


def detector_names():
    return sorted(path.parent.name for path in (ROOT / "detections").glob("*/detection.sql"))


def expand(detector, extension):
    root = ROOT / "detections"
    query = (root / detector / f"detection.{extension}").read_text()
    common = (root / f"sessions.{extension}").read_text()
    # The day view is the same session logic with the idle split widened to day_ms, so a
    # credential's slow activity over 24 hours is judged together.
    query = query.replace("@sessions:day@", common.replace("{idle_ms}", "{day_ms}"))
    return query.replace("@sessions@", common).format_map(config())


def cases(detector):
    data = json.loads((ROOT / "detections" / detector / "fixtures/cases.json").read_text())
    events, expected = [], set()
    for case in data:
        actor = case["actor"]
        if case["positive"]:
            expected.add(actor)
        for index, overrides in enumerate(case["events"]):
            ts = 1704067200000 + 1000 * index
            item = dict(
                event_id=f"{actor}-{index:03}",
                actor=actor,
                role_arn="role/fixture",
                event_time=ts,
                ingest_time=ts + 600000,
                service="sts",
                api="GetCallerIdentity",
            )
            item.update(overrides)
            events.append(Event(**item))
    return events, expected


def store_events(db, events):
    columns = Event.model_fields.keys()
    numeric = {name for name, field in Event.model_fields.items() if field.annotation is int}
    db.execute(
        "create or replace table events ("
        + ", ".join(f"{key} {'bigint' if key in numeric else 'varchar'}" for key in columns)
        + ")"
    )
    if events:
        types = ", ".join(f"'{k}':'{'BIGINT' if k in numeric else 'VARCHAR'}'" for k in columns)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.ndjson"
            with path.open("w", encoding="utf-8", newline="\n") as stream:
                stream.writelines(e.model_dump_json() + "\n" for e in events)
            db.execute(
                "INSERT INTO events SELECT * FROM read_json(?, format='newline_delimited', "
                "columns={" + types + "})",
                [str(path)],
            )


def query_rows(db, detector):
    return sorted(
        (str(actor), str(evidence))
        for actor, evidence in db.execute(expand(detector, "sql")).fetchall()
    )


def sql_fixture(detector):
    rows, expected = cases(detector)
    with duckdb.connect() as db:
        store_events(db, rows)
        result = query_rows(db, detector)
    assert {actor for actor, _ in result} == expected, (detector, result, expected)
    return result
