"""Identities that can reach the data and also destroy the record of reaching it.

The tool's premise is that an absent event only means no access when the event
would have existed. An identity able to stop the trail, delete the log objects
or disable the key had both: the access and the means to leave no trace. For
those identities logging being on licenses nothing.

Log configuration checkers do not compute reach, and reach tools do not treat
the log destination as special, so the join is not made anywhere.
"""
from __future__ import annotations

from pathtriage import record as R
from pathtriage.eval import iam

# What each action does to the evidence, grouped because the report says which
# capability an identity has rather than listing API names.
STOP = "stop recording"
DESTROY = "destroy stored logs"
BREAK = "break integrity or readability"

TRAIL_ACTIONS = {
    "cloudtrail:StopLogging": STOP,
    "cloudtrail:DeleteTrail": STOP,
    "cloudtrail:UpdateTrail": STOP,
    "cloudtrail:PutEventSelectors": STOP,
    "cloudtrail:DeleteEventDataStore": DESTROY,
    "cloudtrail:UpdateEventDataStore": DESTROY,
}
BUCKET_ACTIONS = {
    "s3:DeleteObject": DESTROY,
    "s3:DeleteObjectVersion": DESTROY,
    "s3:PutBucketLifecycleConfiguration": DESTROY,
    "s3:PutBucketPolicy": BREAK,
    "s3:PutBucketVersioning": BREAK,
}
KEY_ACTIONS = {
    "kms:ScheduleKeyDeletion": BREAK,
    "kms:DisableKey": BREAK,
    "kms:PutKeyPolicy": BREAK,
}
GROUP_ACTIONS = {
    "logs:DeleteLogGroup": DESTROY,
    "logs:PutRetentionPolicy": DESTROY,
}

READ_ACTIONS = {
    "AWS::S3::Bucket": ("s3:GetObject",),
    "AWS::DynamoDB::Table": ("dynamodb:GetItem", "dynamodb:Query",
                             "dynamodb:Scan"),
    "AWS::SecretsManager::Secret": ("secretsmanager:GetSecretValue",),
    "AWS::RDS::DBInstance": ("rds-db:connect",),
}


def statements_for(snap, identity):
    """Every statement an identity carries, inline and attached."""
    out = []
    for document in (identity.get("inline") or {}).values():
        out.extend(iam.parse_statements(document))
    for arn in identity.get("attached") or []:
        policy = (snap.policies or {}).get(arn)
        if policy and policy.get("document"):
            out.extend(iam.parse_statements(policy["document"]))
    return out


def evidence_targets(snap):
    """Everything holding or controlling the record, with what it is."""
    out = []
    for trail in (snap.records or {}).get("trails") or []:
        out.append({"kind": "trail", "arn": trail.get("arn", ""),
                    "name": trail.get("name", ""), "actions": TRAIL_ACTIONS})
        bucket = trail.get("log_bucket")
        if bucket:
            out.append({"kind": "log bucket",
                        "arn": f"arn:aws:s3:::{bucket}", "name": bucket,
                        "actions": BUCKET_ACTIONS})
        key = trail.get("kms_key_id")
        if key:
            out.append({"kind": "log key", "arn": key, "name": key,
                        "actions": KEY_ACTIONS})
        group = trail.get("cloudwatch_log_group_arn")
        if group:
            out.append({"kind": "log group", "arn": group, "name": group,
                        "actions": GROUP_ACTIONS})
    for store in (snap.records or {}).get("event_data_stores") or []:
        out.append({"kind": "event data store", "arn": store.get("arn", ""),
                    "name": store.get("name", ""), "actions": TRAIL_ACTIONS})
    seen, unique = set(), []
    for target in out:
        if target["arn"] in seen:
            continue
        seen.add(target["arn"])
        unique.append(target)
    return unique


def _allows(statements, action, resource):
    try:
        return bool(iam.evaluate(statements, action, resource).allowed)
    except Exception:  # noqa: BLE001 - an unevaluable statement is not an allow
        return False


def can_tamper(snap, identity):
    """Which parts of the evidence this identity can act on."""
    statements = statements_for(snap, identity)
    if not statements:
        return []
    found = []
    for target in evidence_targets(snap):
        for action, effect in target["actions"].items():
            resources = [target["arn"]]
            if target["kind"] == "log bucket":
                resources.append(target["arn"] + "/*")
            if any(_allows(statements, action, r) for r in resources):
                found.append({"target": target["name"], "kind": target["kind"],
                              "action": action, "effect": effect})
    return found


def reaches(snap, identity):
    """Which data stores this identity can read."""
    statements = statements_for(snap, identity)
    if not statements:
        return []
    out = []
    for arn, store in (snap.resources or {}).items():
        actions = READ_ACTIONS.get(store.get("type"), ())
        targets = [arn, arn + "/*"] if store.get("type") == \
            "AWS::S3::Bucket" else [arn]
        for action in actions:
            if any(_allows(statements, action, t) for t in targets):
                out.append({"store": arn, "name": store.get("name", ""),
                            "action": action})
                break
    return out


RULE = "APT-TAMPER"


def findings(snap):
    """Identities ordered by whether the evidence sits inside their reach."""
    rows = []
    sources = ["iam:ListRoles", "iam:ListUsers", "iam:GetPolicyVersion",
               "cloudtrail:DescribeTrails"]
    for arn, identity in (snap.identities or {}).items():
        stores = reaches(snap, identity)
        tampering = can_tamper(snap, identity)
        row = {
            "arn": arn, "name": identity.get("name", ""),
            "kind": identity.get("kind", ""),
            "reaches": stores, "tampers": tampering,
            "both": bool(stores and tampering),
            "effects": sorted({t["effect"] for t in tampering}),
        }
        # The fingerprint leaves the account out, so the same pattern in two
        # client accounts shares an identifier.
        R.stamp(row, RULE, identity.get("name", ""),
                [s["store"] for s in stores],
                [f"{t['kind']}:{t['action']}" for t in tampering],
                reach_count=R.measured(len(stores), *sources),
                tamper_count=R.measured(len(tampering), *sources))
        rows.append(row)
    rows.sort(key=lambda r: (not r["both"], -len(r["reaches"]),
                             -len(r["tampers"])))
    return rows


def headline(rows):
    both = [r for r in rows if r["both"]]
    return {"count": len(both), "identities": [r["name"] for r in both],
            "line": f"{len(both)} identit{'y' if len(both) == 1 else 'ies'} "
                    "can both reach data and destroy the evidence"}
