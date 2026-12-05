import json
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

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
        result = rpc(url, "tools/call", name="sample_identity", arguments={})
        elapsed = (time.perf_counter_ns() - start) / 1e6
        settings = json.loads(result["content"][0]["text"])
        if (
            settings["AWS_ENDPOINT_URL"] != url + "/aws"
            or settings["CANARYPULSE_GATEWAY_URL"] != url + "/gateway"
            or urlsplit(url).hostname != "127.0.0.1"
        ):
            raise ValueError("Unexpected local demo endpoint")
        sts = boto3.client(
            "sts",
            endpoint_url=settings["AWS_ENDPOINT_URL"],
            region_name=settings["AWS_DEFAULT_REGION"],
            aws_access_key_id=settings["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=settings["AWS_SECRET_ACCESS_KEY"],
            config=Config(retries={"max_attempts": 0}, proxies={}),
        )
        try:
            sts.get_caller_identity()
        except ClientError as ex:
            if ex.response["Error"]["Code"] != "AccessDenied":
                raise
        finally:
            sts.close()
        try:
            with urlopen(
                Request(
                    settings["CANARYPULSE_GATEWAY_URL"],
                    b"",
                    headers={"Authorization": "Bearer " + settings["AWS_ACCESS_KEY_ID"]},
                ),
                timeout=5,
            ):
                raise AssertionError("Local gateway must deny the test token")
        except HTTPError as ex:
            if ex.code != 403:
                raise
        events = list(sensor.events)
    return {
        "list_to_use_ms": (events[2]["monotonic_ns"] - events[1]["monotonic_ns"]) / 1e6,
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
