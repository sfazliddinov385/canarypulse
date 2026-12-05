"""Deterministic schedules and activity distributions of benign cloud jobs."""

from dataclasses import dataclass
from random import Random

from canarypulse.ingest.models import Event


@dataclass(frozen=True)
class Workload:
    name: str
    count: int
    mean_gap_ms: int
    calls: tuple[str, ...]
    denied_rate: float


WORKLOADS = [
    Workload(
        "terraform", 120, 320, ("ec2.DescribeInstances", "s3.ListBuckets", "ec2.CreateTags"), 0.02
    ),
    Workload(
        "ci_oidc",
        68,
        620,
        ("sts.GetCallerIdentity", "ecr.GetAuthorizationToken", "ecs.UpdateService"),
        0.01,
    ),
    Workload("controller", 95, 520, ("ec2.DescribeInstances", "eks.DescribeCluster"), 0.002),
    Workload(
        "posture_scanner",
        92,
        460,
        ("ec2.DescribeInstances", "iam.ListRoles", "s3.ListBuckets", "kms.ListKeys"),
        0.33,
    ),
    Workload(
        "new_pipeline",
        55,
        820,
        ("sts.GetCallerIdentity", "ecr.GetAuthorizationToken", "ecs.UpdateService"),
        0.08,
    ),
    Workload(
        "terraform_new_module",
        110,
        410,
        ("ec2.DescribeInstances", "s3.ListBuckets", "ec2.CreateTags"),
        0.035,
    ),
    Workload(
        "debug_permissions", 33, 2150, ("iam.ListRoles", "s3.GetObject", "kms.DescribeKey"), 0.63
    ),
    Workload("sdk_retry", 78, 450, ("s3.GetObject",), 0.85),
    Workload(
        "incident_responder",
        36,
        6400,
        ("iam.ListRoles", "kms.ListKeys", "s3.ListBuckets", "ec2.DescribeInstances"),
        0.12,
    ),
    Workload(
        "region_failover",
        65,
        780,
        ("ecs.UpdateService", "ec2.DescribeInstances", "sts.GetCallerIdentity"),
        0.06,
    ),
]


def benign_events(workload, start, actor, rng: Random, count=None):
    instant = start
    for index in range(count or workload.count):
        instant += max(1, int(rng.expovariate(1 / workload.mean_gap_ms)))
        service, api = rng.choice(workload.calls).split(".")
        observed = instant // 1000 * 1000
        yield Event(
            event_id=f"{actor}.{index}",
            event_time=observed,
            ingest_time=observed + int(rng.triangular(60000, 570000, 270000)),
            actor=actor,
            role_arn=f"arn:aws:iam::000000000000:role/{workload.name}",
            service=service,
            api=api,
            source_ip="192.0.2.12",
            network="lab-east",
            denied=int(rng.random() < workload.denied_rate),
            arg_hash=str(rng.randrange(5)) if workload.name == "debug_permissions" else api,
            stage=(
                "identity"
                if api == "GetCallerIdentity"
                else "discovery"
                if api.startswith("Describe")
                else "write"
                if api.startswith(("Create", "Update"))
                else "enumeration"
            ),
        )
