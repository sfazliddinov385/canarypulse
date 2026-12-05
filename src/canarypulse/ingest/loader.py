"""Apply historical role context before detection and deduplicate delivered events."""

import json
from collections import defaultdict
from datetime import datetime

from .normalize import normalize

DAY = 86400000


class History:
    """Role history. A value is familiar after `min_days` distinct days inside the window.

    One busy day cannot make an operation familiar, which limits how much a single
    undetected session can teach the baseline.
    """

    def __init__(self, min_days=2):
        self.first = {}
        self.last = defaultdict(dict)
        self.min_days = min_days

    def observe(self, event):
        role = event.role_arn
        self.first[role] = min(self.first.get(role, event.event_time), event.event_time)
        for key in (
            ("api", event.service, event.api),
            ("network", event.network),
            ("model", event.model_id),
        ):
            day = event.event_time // DAY
            days = self.last[role].setdefault(key, [])
            if day not in days:
                days.append(day)
                days.sort()
                del days[: -self.min_days]

    def enrich(self, event, as_of):
        role = event.role_arn
        event.warm = int(role in self.first and as_of - self.first[role] >= 7 * DAY)
        seen = self.last.get(role, {})

        def unseen(key):
            recent = [d for d in seen.get(key, ()) if d * DAY >= as_of - 30 * DAY]
            return len(recent) < self.min_days

        event.novel = int(event.warm and unseen(("api", event.service, event.api)))
        event.new_network = int(
            bool(event.warm and event.network and unseen(("network", event.network)))
        )
        event.new_model = int(
            bool(event.warm and event.model_id and unseen(("model", event.model_id)))
        )
        return event


def raw_records(path):
    text = path.read_text(encoding="utf-8-sig")
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        yield from (json.loads(line) for line in text.splitlines() if line.strip())
    else:
        yield from (obj if isinstance(obj, list) else obj.get("Records", [obj]))


def import_trace(path, registered=(), as_of=None, registered_arns=()):
    events = []
    seen = set()
    for raw in raw_records(path):
        key = raw["eventID"]
        if key in seen:
            continue
        seen.add(key)
        ts = int(datetime.fromisoformat(raw["eventTime"].replace("Z", "+00:00")).timestamp() * 1000)
        event = normalize(raw, ts if as_of is None else max(as_of, ts))
        identity = raw.get("userIdentity") or {}
        event.canary = int(
            identity.get("accessKeyId") in registered or identity.get("arn") in registered_arns
        )
        events.append(event)
    return events
