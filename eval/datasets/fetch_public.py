"""Fetch immutable public CloudTrail fixtures from Splunk attack_data under Apache-2.0."""

import hashlib
import json
import tempfile
import urllib.request
from pathlib import Path

import duckdb

from canarypulse.detect.engine import detector_names, query_rows, store_events
from canarypulse.ingest.loader import import_trace

REV = "282ddc739c551822584515f10fc7849d1f736bba"
FILES = {
    "T1530/aws_exfil_high_no_getobject/cloudtrail.json": "c71e5bf5d092955415d3a94f446681a1bc55a66f0d765b2cf9b3718edbf7461b",
    "T1087.004/aws_invoke_model_access_denied/cloudtrail.json": "8da5f22e842c0c8cad3213028beffb8893e1de186ae07012c5b262390b98c112",
    "T1078/aws_createaccesskey/aws_cloudtrail_events.json": "88c3aadd3cd9afc4db25fecd488b7eced3b1e0160f1f20592c043b327e853a8e",
}


def evaluate():
    results = []
    with tempfile.TemporaryDirectory() as tmp, duckdb.connect() as db:
        for index, (name, digest) in enumerate(FILES.items()):
            url = f"https://media.githubusercontent.com/media/splunk/attack_data/{REV}/datasets/attack_techniques/{name}"
            with urllib.request.urlopen(url, timeout=45) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"Public trace checksum changed: {name}")
            path = Path(tmp) / f"{index}.json"
            path.write_bytes(data)
            events = import_trace(path)
            store_events(db, events)
            results.append(
                dict(
                    file=name,
                    sha256=digest,
                    events=len(events),
                    actors=len({e.actor for e in events}),
                    hits={d: len(query_rows(db, d)) for d in detector_names()},
                )
            )
    return dict(
        revision=REV,
        license="Apache-2.0",
        traces=results,
        limitations="No historical role baseline, original ingest times, gateway or canary registry. Counts describe coverage on the supplied rows.",
    )


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
