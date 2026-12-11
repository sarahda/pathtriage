"""Identities that reach the data and can also destroy the record.

Logging being on only licenses an exclusion when the attacker could not have
removed the record. These tests are about the shapes that look safe: a trail
switched on, a bucket covered, and one identity holding both the read and the
delete.

Run:  python3 -m pytest tests/test_tamper.py -q
"""
from __future__ import annotations

from pathtriage import snapshot as S
from pathtriage import tamper as T

BUCKET = "arn:aws:s3:::customer-data"
LOGS = "arn:aws:s3:::org-trail-logs"


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resources):
    return {"Effect": "Allow",
            "Action": actions if isinstance(actions, list) else [actions],
            "Resource": resources if isinstance(resources, list) else [resources]}


def identity(name, inline=None, attached=(), kind="role"):
    return {"name": name, "kind": kind, "path": "/", "trust_policy": None,
            "attached": list(attached), "inline": inline or {}, "groups": [],
            "boundary_arn": None, "service_linked": False}


def snap_with(identities, policies=None, trail=True, store=True):
    snap = S.Snapshot(provider="aws", account="1", collected_at=S.now())
    snap.identities = identities
    snap.policies = policies or {}
    if store:
        snap.resources[BUCKET] = {"type": "AWS::S3::Bucket",
                                  "name": "customer-data",
                                  "region": "ap-southeast-2",
                                  "resource_policy": None}
    snap.records = {"event_data_stores": [], "s3_access_logging": {},
                    "log_bucket_lifecycle": {},
                    "trails": [{
                        "arn": "arn:aws:cloudtrail:ap-southeast-2:1:trail/org",
                        "name": "org", "log_bucket": "org-trail-logs",
                        "kms_key_id": "arn:aws:kms:ap-southeast-2:1:key/abc",
                        "cloudwatch_log_group_arn":
                            "arn:aws:logs:ap-southeast-2:1:log-group:ct:*",
                        "logging": True, "log_file_validation": True,
                        "selectors": {"basic": None, "advanced": None}}]
                    if trail else []}
    return snap


# ------------------------------------------------------------------- targets

def test_every_place_the_record_lives_is_a_target():
    targets = T.evidence_targets(snap_with({}))
    kinds = {t["kind"] for t in targets}
    assert kinds == {"trail", "log bucket", "log key", "log group"}


def test_the_same_bucket_used_by_two_trails_is_one_target():
    snap = snap_with({})
    snap.records["trails"].append(dict(snap.records["trails"][0],
                                       arn="…/trail/second", name="second"))
    buckets = [t for t in T.evidence_targets(snap) if t["kind"] == "log bucket"]
    assert len(buckets) == 1


# ------------------------------------------------------------- the two halves

def test_an_identity_that_only_reads_data_is_not_a_finding():
    snap = snap_with({"a": identity(
        "reader", {"p": policy(allow("s3:GetObject", BUCKET + "/*"))})})
    row = T.findings(snap)[0]
    assert row["reaches"] and not row["tampers"]
    assert row["both"] is False


def test_an_identity_that_only_touches_the_logs_is_not_a_finding():
    snap = snap_with({"a": identity(
        "janitor", {"p": policy(allow("s3:DeleteObject", LOGS + "/*"))})})
    row = T.findings(snap)[0]
    assert row["tampers"] and not row["reaches"]
    assert row["both"] is False


def test_holding_both_is_the_finding():
    snap = snap_with({"a": identity("ci-deploy", {"p": policy(
        allow("s3:GetObject", BUCKET + "/*"),
        allow("cloudtrail:StopLogging", "*"))})})
    row = T.findings(snap)[0]
    assert row["both"] is True
    assert T.headline(T.findings(snap))["count"] == 1


# --------------------------------------------------- what counts as tampering

def test_stopping_the_trail_counts():
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("cloudtrail:StopLogging", "*"))})})
    assert any(t["effect"] == T.STOP for t in T.findings(snap)[0]["tampers"])


def test_deleting_log_objects_counts():
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("s3:DeleteObject", LOGS + "/*"))})})
    assert any(t["effect"] == T.DESTROY for t in T.findings(snap)[0]["tampers"])


def test_expiring_the_log_bucket_counts_as_destruction():
    """A lifecycle rule removes the record without a delete call."""
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("s3:PutBucketLifecycleConfiguration", LOGS))})})
    assert any(t["effect"] == T.DESTROY for t in T.findings(snap)[0]["tampers"])


def test_disabling_the_key_counts_as_breaking_the_record():
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("kms:ScheduleKeyDeletion", "*"))})})
    assert any(t["effect"] == T.BREAK for t in T.findings(snap)[0]["tampers"])


def test_a_wildcard_admin_holds_everything():
    snap = snap_with({"a": identity("admin", {"p": policy(
        allow("*", "*"))})})
    row = T.findings(snap)[0]
    assert row["both"] is True
    assert set(row["effects"]) == {T.STOP, T.DESTROY, T.BREAK}


# ------------------------------------------------------- what must not count

def test_an_explicit_deny_removes_the_capability():
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("s3:*", "*"),
        {"Effect": "Deny", "Action": "s3:DeleteObject",
         "Resource": [LOGS, LOGS + "/*"]})})})
    row = T.findings(snap)[0]
    assert not any(t["action"] == "s3:DeleteObject" for t in row["tampers"])


def test_delete_on_another_bucket_is_not_tampering():
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("s3:DeleteObject", "arn:aws:s3:::scratch/*"))})})
    assert not T.findings(snap)[0]["tampers"]


def test_read_on_another_bucket_is_not_reach():
    snap = snap_with({"a": identity("x", {"p": policy(
        allow("s3:GetObject", "arn:aws:s3:::public/*"))})})
    assert not T.findings(snap)[0]["reaches"]


def test_an_identity_with_no_statements_finds_nothing():
    snap = snap_with({"a": identity("empty")})
    row = T.findings(snap)[0]
    assert not row["reaches"] and not row["tampers"]


# ------------------------------------------------------- attached policies

def test_a_grant_through_an_attached_managed_policy_counts():
    """The grant that a policy name alone would hide."""
    arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    snap = snap_with(
        {"a": identity("via-managed", attached=[arn])},
        policies={arn: {"name": "AdministratorAccess", "scope": "aws",
                        "document": policy(allow("*", "*"))}})
    assert T.findings(snap)[0]["both"] is True


def test_an_attached_policy_whose_document_is_missing_grants_nothing():
    """A document that could not be read must not be read as an allow."""
    arn = "arn:aws:iam::1:policy/unknown"
    snap = snap_with({"a": identity("x", attached=[arn])})
    row = T.findings(snap)[0]
    assert not row["reaches"] and not row["tampers"]


# ------------------------------------------------------------------ ordering

def test_identities_holding_both_come_first():
    snap = snap_with({
        "a": identity("reader", {"p": policy(allow("s3:GetObject", BUCKET + "/*"))}),
        "b": identity("both", {"p": policy(allow("s3:GetObject", BUCKET + "/*"),
                                           allow("cloudtrail:StopLogging", "*"))}),
    })
    assert T.findings(snap)[0]["name"] == "both"


def test_an_account_with_no_trail_has_nothing_to_tamper_with():
    """The empty result has to be real rather than a missing input.

    With no trail there is no evidence to destroy, so no identity can be a
    finding. The verdict is correct and tells the operator nothing is
    recorded, which the ladder reports separately.
    """
    snap = snap_with({"a": identity("admin", {"p": policy(allow("*", "*"))})},
                     trail=False)
    row = T.findings(snap)[0]
    assert row["tampers"] == []
    assert row["reaches"], "reach should still be computed without a trail"
