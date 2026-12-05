"""Generate observations only. No SDK calls, commands, targets, or active clients."""

from random import Random

from canarypulse.ingest.models import Event
from eval.lag_model import arrival

DELAYS = [0.1, 0.5, 2, 5, 15, 60, 180, 600, 3600]
SERVICES = ["compute", "identity", "storage", "keys", "metrics", "queue", "billing", "models"]
ENTRIES = ["canary", "developer", "ci_role", "gateway"]
OVERLAPS = [0, 0.25, 0.5, 0.75, 1]


def published_gaps(rng):
    # AWS MadPot (2026-12-03): https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence
    # Published aggregate shape, with synthetic ordering and exact duration.
    small = [rng.uniform(0.1, 0.49) for _ in range(23)]
    pauses = [30.0, 46.0, 68.0]
    middle = [rng.uniform(4, 11) for _ in range(67)]
    scale = (762 - sum(small) - sum(pauses)) / sum(middle)
    gaps = small + pauses + [n * scale for n in middle]
    rng.shuffle(gaps)
    return gaps


def incident(index, seed, start, actor, role, known):
    rng = Random(7919 * seed + index)
    entry = ENTRIES[(index + seed) % len(ENTRIES)]
    source = {"canary": "decoy", "gateway": "gateway"}.get(entry, "cloudtrail")
    profile = "published" if index % 11 == 0 else "fixed"
    pace = DELAYS[(index + seed) % len(DELAYS)]
    if profile == "published":
        gaps = published_gaps(rng)
    else:
        gaps = [pace * rng.uniform(0.85, 1.15) for _ in range(rng.randint(20, 42))]
        if pace < 5:
            gaps[len(gaps) // 2] += rng.uniform(12, 32)
    breadth = rng.randint(2, 8)
    overlap = rng.choice(OVERLAPS)
    networks = rng.randint(1, 10)
    label = rng.choice([True, False])
    artifact = rng.choice(["none", "scheduled-job", "extra-key", "both"])
    events = []
    ts = start
    for i in range(len(gaps) + 1):
        if i:
            ts += round(gaps[i - 1] * 1000)
        stage = ["discovery", "identity", "enumeration", "write"][min(3, 4 * i // (len(gaps) + 1))]
        if rng.random() < overlap:
            service, api = rng.choice(known).split(".")
        else:
            service = SERVICES[i % breadth]
            api = stage.title() + "Activity"
        observed = ts // 1000 * 1000 if source == "cloudtrail" else ts
        net = i % networks
        events.append(
            Event(
                event_id=f"{actor}.{i:03}",
                actor=actor,
                role_arn=role,
                sensor=source,
                event_time=observed,
                ingest_time=arrival(observed, source, rng),
                service=service,
                api=api,
                source_ip=f"198.51.100.{net + 1}",
                network=f"lab-net-{net + 1}",
                stage=stage,
                denied=int(rng.random() < 0.31),
                arg_hash=str(rng.randrange(8)),
                canary=int(entry == "canary" and i == 1),
                subject_name="probe-i32" if label else "",
                model_id="demo-v2" if source == "gateway" else "",
                bulk=int(source == "gateway" and i % 4 == 0),
            )
        )
    artifact_names = {
        "none": [],
        "scheduled-job": ["scheduled-job"],
        "extra-key": ["extra-key"],
        "both": ["scheduled-job", "extra-key"],
    }[artifact]
    artifact_times = {}
    for event, name in zip(reversed(events), artifact_names):
        artifact_times[name] = dict(
            created=event.event_time, arrival=event.ingest_time, event_id=event.event_id
        )
        event.denied = 0
        event.subject_name = (event.subject_name + " fixture-" + name).strip()
    return events, dict(
        entry=entry,
        pace="published" if profile == "published" else pace,
        breadth=breadth,
        overlap=overlap,
        networks=networks,
        label=label,
        persistence=artifact,
        artifact_times=artifact_times,
        source=source,
    )
