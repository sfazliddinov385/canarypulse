"""Run real SPL in a disposable, loopback-only Splunk. Compare exact evidence rows."""

import argparse
import base64
import json
import os
import secrets
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from canarypulse import ROOT
from canarypulse.detect.engine import cases, detector_names, expand, sql_fixture


class Lab:
    def __init__(self, project, password):
        self.project = project
        self.password = password
        self.env = dict(os.environ, SPLUNK_PASSWORD=password)
        self.ctx = (
            ssl._create_unverified_context()
        )  # Disposable loopback TLS with a self-signed cert.
        self.url = ""

    def compose(self, *args):
        return subprocess.check_output(
            [
                "docker",
                "compose",
                "-p",
                self.project,
                "-f",
                str(ROOT / "docker-compose.splunk.yml"),
                *args,
            ],
            env=self.env,
            text=True,
        ).strip()

    def request(self, path, fields=None):
        if os.environ.get("ACT") == "true":
            # A containerized Actions runner has its own loopback interface.
            # Send the same authenticated HTTPS request from the Splunk container.
            client = """import sys,json,urllib.request,urllib.parse,ssl,base64,os
path,fields=json.load(sys.stdin)
auth=base64.b64encode(('admin:'+os.environ['SPLUNK_PASSWORD']).encode()).decode()
data=urllib.parse.urlencode(fields).encode() if fields is not None else None
req=urllib.request.Request('https://127.0.0.1:8089'+path,data,headers={'Authorization':'Basic '+auth})
with urllib.request.urlopen(req,context=ssl._create_unverified_context(),timeout=40) as response:
    sys.stdout.write(response.read().decode())"""
            command = [
                "docker",
                "compose",
                "-p",
                self.project,
                "-f",
                str(ROOT / "docker-compose.splunk.yml"),
                "exec",
                "-T",
                "splunk",
                "/opt/splunk/bin/splunk",
                "cmd",
                "python3",
                "-c",
                client,
            ]
            return subprocess.check_output(
                command, env=self.env, input=json.dumps([path, fields]), text=True
            )
        data = urllib.parse.urlencode(fields).encode() if fields is not None else None
        auth = base64.b64encode(f"admin:{self.password}".encode()).decode()
        req = urllib.request.Request(
            self.url + path, data=data, headers={"Authorization": f"Basic {auth}"}
        )
        with urllib.request.urlopen(req, context=self.ctx, timeout=40) as resp:
            return resp.read().decode()

    def ready(self):
        self.compose("up", "-d")
        container = self.compose("ps", "-q", "splunk")
        for _ in range(120):
            status = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", container], text=True
            ).strip()
            if status == "healthy":
                break
            time.sleep(3)
        else:
            raise TimeoutError("Splunk container health check failed")
        self.url = "https://" + self.compose("port", "splunk", "8089")
        for _ in range(120):
            try:
                self.request("/services/server/info?output_mode=json")
                return
            except (OSError, subprocess.CalledProcessError):
                time.sleep(3)
        raise TimeoutError("Splunk management API failed to become ready")

    def search(self, query):
        payload = self.request(
            "/services/search/v2/jobs/export",
            dict(
                search="search " + query,
                output_mode="json",
                earliest_time="0",
                latest_time="+10y",
                preview="false",
            ),
        )
        rows = []
        for line in payload.splitlines():
            obj = json.loads(line)
            for message in obj.get("messages", []):
                if message["type"] in ("ERROR", "FATAL"):
                    raise ValueError(message)
            if "result" in obj and not obj.get("preview"):
                rows.append(obj["result"])
        return rows

    def index(self, detector):
        events, _ = cases(detector)
        token = uuid.uuid4().hex
        remote = f"/tmp/canarypulse-{token}.json"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text("".join(e.model_dump_json() + "\n" for e in events), encoding="utf-8")
            self.compose("cp", str(path), "splunk:" + remote)
        self.compose(
            "exec",
            "-T",
            "-u",
            "splunk",
            "splunk",
            "/opt/splunk/bin/splunk",
            "add",
            "oneshot",
            remote,
            "-index",
            "main",
            "-sourcetype",
            "_json",
            "-auth",
            f"admin:{self.password}",
        )
        query = f'index=main source="{remote}"'
        for _ in range(50):
            count = self.search(query + " | stats count")
            if count and int(count[0]["count"]) == len(events):
                return query
            time.sleep(1)
        raise TimeoutError(f"Fixture indexing incomplete: {detector}")

    def check(self, name, negative_control):
        expected = sql_fixture(name)
        base = self.index(name)
        search = base + " " + expand(name, "spl")

        def result(q):
            return sorted((r["actor"], r["evidence"]) for r in self.search(q))

        actual = result(search)
        compare(expected, actual)
        if negative_control:
            try:
                compare(expected, result(search + " | where 1=0"))
            except AssertionError:
                pass
            else:
                raise AssertionError("mutated SPL unexpectedly passed")
        print(
            f"{name}: {len(actual)} matched rows; negative control={negative_control}", flush=True
        )
        return {"rows": actual, "negative_control_rejected": negative_control}


def compare(expected, actual):
    if actual != expected:
        raise AssertionError("SPL evidence differs from SQL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector", action="append", choices=detector_names())
    parser.add_argument("--negative-control", action="store_true")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--reuse", help="Reuse a project you started; set SPLUNK_PASSWORD")
    args = parser.parse_args()
    lab = Lab(
        args.reuse or "canarypulse-" + uuid.uuid4().hex[:10],
        os.environ.get("SPLUNK_PASSWORD") or "Cp!" + secrets.token_hex(20),
    )
    try:
        lab.ready()
        checks = {
            name: lab.check(name, args.negative_control)
            for name in args.detector or detector_names()
        }
        if args.out:
            info = json.loads(lab.request("/services/server/info?output_mode=json"))
            args.out.write_text(
                json.dumps(
                    {"splunk_version": info["entry"][0]["content"]["version"], "checks": checks},
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
    finally:
        if not args.reuse:
            lab.compose("down", "-v", "--remove-orphans")


if __name__ == "__main__":
    main()
