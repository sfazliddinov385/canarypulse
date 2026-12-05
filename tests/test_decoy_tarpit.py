import json
from io import StringIO
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from canarypulse.deception.canary_forge import bait
from canarypulse.deception.decoy_server import serving
from canarypulse.deception.scripted_client import rpc
from canarypulse.ingest.models import Event
from canarypulse.report.packet import packet


def test_trip_and_regular_use():
    with serving(0) as (server, url):
        assert len(rpc(url, "tools/list")["tools"]) == 3
        for name in ("clock_status", "sample_identity"):
            rpc(url, "tools/call", name=name, arguments={})
        assert [e["canary"] for e in server.events] == [0, 0, 1]
        settings = bait(url, server.identifier)
        assert len(settings["AWS_ACCESS_KEY_ID"]) == 20
        for key in [server.identifier, "unregistered"]:
            req = Request(
                settings["AWS_ENDPOINT_URL"],
                b"",
                headers={"Authorization": f"AWS4-HMAC-SHA256 Credential={key}/demo"},
            )
            try:
                urlopen(req)
            except HTTPError as err:
                assert err.code == 403
        assert [e["canary"] for e in list(server.events)[-2:]] == [1, 0]
        assert server.identifier not in json.dumps(list(server.events))


def test_sensor_journal_replays_nested_gateway_path():
    journal = StringIO()
    with serving(0, journal) as (server, url):
        req = Request(
            url + "/gateway/v1/models", headers={"Authorization": "Bearer " + server.identifier}
        )
        try:
            urlopen(req)
        except HTTPError as err:
            assert err.code == 403
        event = Event.model_validate_json(journal.getvalue())
        assert event.sensor == "gateway" and event.canary == 1
        assert server.identifier not in journal.getvalue()
    assert len(packet([event, event])["alerts"]) == 1


def test_delay_budget_is_per_source_and_globally_bounded(monkeypatch):
    from canarypulse.deception import decoy_server

    slept = []
    monkeypatch.setattr(decoy_server.time, "sleep", slept.append)
    with decoy_server.Sensor(delay=5) as sensor:
        for _ in range(6):
            sensor.hold("127.0.0.1")
        sensor.hold("127.0.0.2")
        assert slept == [1.0] * 5
        sensor.delay_slots.acquire()
        sensor.delay_slots.acquire()
        sensor.hold("127.0.0.3")
        assert len(slept) == 5
