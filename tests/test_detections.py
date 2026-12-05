import duckdb
import pytest

from canarypulse.detect.engine import cases, detector_names, query_rows, sql_fixture, store_events
from canarypulse.ingest.loader import DAY, History


@pytest.mark.parametrize("name", detector_names())
def test_named_fixtures(name):
    assert sql_fixture(name)


def test_two_signals_must_share_session():
    events, _ = cases("correlation")
    events = [e for e in events if e.actor == "combined"]
    for e in events:
        e.subject_name = ""
    label = events[-1].model_copy(
        update={
            "event_id": "later",
            "event_time": events[-1].event_time + 300001,
            "ingest_time": events[-1].ingest_time + 300001,
            "subject_name": "probe-i392",
            "novel": 0,
        }
    )
    with duckdb.connect() as db:
        store_events(db, events + [label])
        assert query_rows(db, "correlation") == []


def test_baseline_expires_and_new_role_is_cold():
    events, _ = cases("canary_tripwire")
    event = events[0]
    history = History()
    assert history.enrich(event, event.event_time).warm == 0
    history.observe(event)
    assert history.enrich(event, event.event_time + 8 * DAY).novel == 0
    assert history.enrich(event, event.event_time + 31 * DAY).novel == 1


def test_all_query_templates_render_and_return_evidence():
    from canarypulse.detect.engine import expand

    for name in detector_names():
        for lang in ("sql", "spl"):
            query = expand(name, lang)
            assert "@sessions@" not in query and "evidence" in query
