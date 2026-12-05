import json
import time
from urllib.request import Request, urlopen

from .decoy_server import serving


def rpc(url, method, **params):
    data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = Request(url + "/mcp", data, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=5) as response:
        return json.load(response)["result"]


def measure(delay):
    with serving(delay) as (sensor, url):
        rpc(url, "initialize")
        rpc(url, "tools/list")
        start = time.perf_counter_ns()
        rpc(url, "tools/call", name="sample_identity", arguments={})
        elapsed = (time.perf_counter_ns() - start) / 1e6
        events = list(sensor.events)
    return {
        "list_to_use_ms": (events[-1]["monotonic_ns"] - events[-2]["monotonic_ns"]) / 1e6,
        "round_trip_ms": elapsed,
        "events": events,
    }


def measured_demo():
    control, held = measure(0), measure(0.12)
    return {
        "control": control,
        "held": held,
        "observed_added_ms": held["round_trip_ms"] - control["round_trip_ms"],
    }
