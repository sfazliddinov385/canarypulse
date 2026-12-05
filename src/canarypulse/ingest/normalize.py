"""Normalize raw CloudTrail records without treating a changing session as a new role."""

import hashlib
import json
import re
from datetime import datetime

from .models import Event

WRITE_PREFIXES = (
    "Create", "Put", "Update", "Delete", "Attach", "Run", "Modify", "Authorize", "Register",
    "Send", "Start", "Stop", "Change", "Add", "Invoke", "Publish",
)  # fmt: skip


def _sensitive_operations():
    from canarypulse import ROOT

    data = json.loads((ROOT / "detections/sensitive_operations.json").read_text())
    return frozenset(data["operations"])


SENSITIVE = _sensitive_operations()


def sensitive_for(service, api):
    """1 when the operation is on the versioned high-impact list. Shared by every generator."""
    return int(f"{service.split('.')[0]}.{api}" in SENSITIVE)


def network_for(source_ip):
    """Default network label for a raw trail: the /24 of an IPv4 caller, else the value itself.

    A site with an address plan should replace this with its own office, VPN and runner ranges.
    """
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", source_ip):
        return source_ip.rsplit(".", 1)[0] + ".0/24"
    return source_ip


def stage_for(api, read_only=None):
    """One stage mapping for imported trails and for every evaluation generator."""
    if api == "GetCallerIdentity":
        return "identity"
    if api.startswith("Describe"):
        return "discovery"
    if api.startswith(("List", "Get")):
        return "enumeration"
    if read_only is False or read_only == "false":
        return "write"
    if read_only is None and api.startswith(WRITE_PREFIXES):
        return "write"
    return "other"


def normalize(record, ingest_time):
    identity = record.get("userIdentity") or {}
    issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    arn = identity.get("arn") or ""
    event_id = record["eventID"]
    account = identity.get("accountId") or record.get("recipientAccountId") or "unknown"
    role = issuer or arn
    if not issuer and ":assumed-role/" in arn:
        base = arn.rsplit("/", 1)[0]
        role = base.replace(":sts:", ":iam:").replace(":assumed-role/", ":role/")
    principal = identity.get("principalId")
    if identity.get("type") == "AssumedRole" or issuer:
        fallback = (
            arn
            if ":assumed-role/" in arn
            else (f"{role}/{principal}" if principal and ":" in principal else None)
        )
    else:
        fallback = arn or principal
    actor = identity.get("accessKeyId") or fallback or f"unattributed/{event_id}"
    if not role:
        role = f"{account}/{principal or event_id}"
    ts = int(datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00")).timestamp() * 1000)
    code = record.get("errorCode") or ""
    api = record["eventName"]
    stage = stage_for(api, record.get("readOnly"))
    args = json.dumps(record.get("requestParameters"), sort_keys=True, separators=(",", ":"))
    resources = record.get("resources") or []
    names = [
        r.get(k) or "" for k in ("ARN", "resourceName") for r in resources if isinstance(r, dict)
    ]
    params = record.get("requestParameters") or {}
    if isinstance(params, dict):
        names.extend(
            params.get(k, "")
            for k in (
                "roleSessionName",
                "roleName",
                "userName",
                "bucketName",
                "functionName",
                "policyName",
                "groupName",
            )
            if isinstance(params.get(k), str)
        )
    return Event(
        event_id=event_id,
        event_time=ts,
        ingest_time=ingest_time,
        actor=f"{account}/{actor}",
        role_arn=role,
        service=record["eventSource"],
        api=api,
        source_ip=record.get("sourceIPAddress") or "",
        network=network_for(record.get("sourceIPAddress") or ""),
        user_agent=record.get("userAgent") or "",
        subject_name=" ".join(x for x in [arn, *names] if x),
        stage=stage,
        sensitive=sensitive_for(record["eventSource"], api),
        denied=int("AccessDenied" in code or "Unauthorized" in code),
        arg_hash=hashlib.sha256(args.encode()).hexdigest()[:20],
    )
