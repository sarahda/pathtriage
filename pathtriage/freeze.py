"""Stop the evidence from expiring while the investigation runs.

An investigation takes weeks and retention is often ninety days or less, so
the first action after a breach is to stop the clock. Nothing else in the tool
changes an account, and this does not either by default: it emits the commands
and the operator runs them. An incident is the wrong moment to find out what a
tool does when nobody is watching.

Order matters. Removing the lifecycle rules comes first, versioning before
object lock because the lock needs it, and the lock last: enabling it on a
bucket cannot be undone, and versioning on that bucket can never be suspended
again either.

The default lock mode is GOVERNANCE rather than COMPLIANCE. COMPLIANCE cannot
be lifted by anyone, including the account root, so a log bucket locked in
COMPLIANCE during an incident leaves the client paying to store logs they
cannot remove for the whole retention period. COMPLIANCE is for evidence
headed somewhere that requires true write-once storage, which is a decision
for the operator rather than a default.
"""
from __future__ import annotations

from pathtriage import record as R

SUSPEND_EXPIRY = "suspend expiry"
LOCK = "make objects immutable"
PRESERVE_VERSIONS = "keep overwritten objects"
STOP_THE_CLOCK = "stop the retention clock"


def _step(order, what, why, command, reversible, target):
    return {"order": order, "what": what, "why": why, "command": command,
            "reversible": reversible, "target": target}


GOVERNANCE = "GOVERNANCE"
COMPLIANCE = "COMPLIANCE"


def steps(snap, lock_mode=GOVERNANCE, lock_days=365):
    """What to run, in order, with what each one does and whether it undoes."""
    out, order = [], 0
    records = snap.records or {}
    buckets, groups, stores = set(), set(), []

    for trail in records.get("trails") or []:
        if trail.get("log_bucket"):
            buckets.add(trail["log_bucket"])
        if trail.get("cloudwatch_log_group_arn"):
            groups.add(trail["cloudwatch_log_group_arn"])
    for value in (records.get("s3_access_logging") or {}).values():
        if value.get("target_bucket"):
            buckets.add(value["target_bucket"])
    for eds in records.get("event_data_stores") or []:
        stores.append(eds)

    for bucket in sorted(buckets):
        rules = (records.get("log_bucket_lifecycle") or {}).get(bucket)
        expiring = bool(rules) and any(
            r.get("status") == "Enabled" and r.get("expiration_days")
            for r in rules)
        if expiring or rules is None:
            order += 1
            out.append(_step(
                order, SUSPEND_EXPIRY,
                f"{bucket} expires log objects on a schedule"
                if expiring else
                f"the lifecycle of {bucket} could not be read, so assume it "
                "expires objects",
                # An empty Rules array is refused, so the configuration is
                # deleted rather than replaced with nothing.
                f"aws s3api delete-bucket-lifecycle --bucket {bucket}",
                reversible=True, target=bucket))
        order += 1
        out.append(_step(
            order, PRESERVE_VERSIONS,
            f"an overwrite of a log object in {bucket} is recoverable only "
            "with versioning on, and the object lock below needs it",
            f"aws s3api put-bucket-versioning --bucket {bucket} "
            "--versioning-configuration Status=Enabled",
            reversible=True, target=bucket))

    for group in sorted(groups):
        order += 1
        name = group.split(":log-group:")[-1].rstrip(":*")
        out.append(_step(
            order, STOP_THE_CLOCK,
            f"{name} drops events when its retention elapses",
            f"aws logs put-retention-policy --log-group-name {name} "
            "--retention-in-days 3653",
            reversible=True, target=name))

    for eds in stores:
        days = eds.get("retention_days")
        if days and days < 2555:
            order += 1
            out.append(_step(
                order, STOP_THE_CLOCK,
                f"{eds.get('name', '')} keeps events for {days} days",
                "aws cloudtrail update-event-data-store --event-data-store "
                f"{eds.get('arn', '')} --retention-period 2555",
                reversible=True, target=eds.get("name", "")))

    for bucket in sorted(buckets):
        order += 1
        out.append(_step(
            order, LOCK,
            f"an object lock on {bucket} stops a delete that versioning alone "
            f"would not. Once enabled, the lock cannot be disabled and "
            f"versioning on {bucket} can never be suspended again"
            + (". COMPLIANCE cannot be lifted by anyone, the account root "
               "included" if lock_mode == COMPLIANCE else ""),
            "aws s3api put-object-lock-configuration "
            f"--bucket {bucket} --object-lock-configuration "
            '\'{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":'
            f'{{"Mode":"{lock_mode}","Days":{lock_days}}}}}}}\'',
            reversible=False, target=bucket))
    return out


def plan(snap, lock_mode=GOVERNANCE, lock_days=365):
    """The steps plus what the snapshot could not see."""
    records = snap.records or {}
    gaps = []
    if not (records.get("trails") or records.get("event_data_stores")):
        gaps.append("no trail or event data store is in this snapshot, so "
                    "there may be evidence this plan does not protect")
    for gap in snap.gaps_for(R.UNKNOWN) if hasattr(snap, "gaps_for") else []:
        gaps.append(f"{gap.what}: {gap.scope}")
    rows = steps(snap, lock_mode=lock_mode, lock_days=lock_days)
    return {"steps": rows, "gaps": gaps,
            "irreversible": [s for s in rows if not s["reversible"]],
            "retention_sources": len(records.get("trails") or [])
            + len(records.get("event_data_stores") or [])}
