"""The commands that stop the evidence from expiring.

These run in an account during an incident, so a wrong command costs more
here than anywhere else in the tool. The tests pin the three things that were
wrong in a first draft: the lifecycle removal command, the order the steps
depend on, and how far the object lock cannot be undone.

Run:  python3 -m pytest tests/test_freeze.py -q
"""
from __future__ import annotations

from pathtriage import freeze as F
from pathtriage import snapshot as S


def snap_with(trails=(), lifecycle=None, stores=(), access_logging=None):
    snap = S.Snapshot(provider="aws", account="1", collected_at=S.now())
    snap.records = {"trails": list(trails), "event_data_stores": list(stores),
                    "s3_access_logging": access_logging or {},
                    "log_bucket_lifecycle": lifecycle or {}}
    return snap


def trail(bucket="logs", group=None):
    return {"arn": "arn:aws:cloudtrail:x:1:trail/t", "name": "t",
            "log_bucket": bucket, "cloudwatch_log_group_arn": group,
            "logging": True, "log_file_validation": True,
            "selectors": {"basic": None, "advanced": None}}


def _of(steps, what):
    return [s for s in steps if s["what"] == what]


# ------------------------------------------------------------------ commands

def test_lifecycle_rules_are_deleted_not_replaced_with_nothing():
    """An empty Rules array is refused by the API."""
    steps = F.steps(snap_with([trail()], {"logs": [
        {"id": "a", "status": "Enabled", "expiration_days": 30}]}))
    command = _of(steps, F.SUSPEND_EXPIRY)[0]["command"]
    assert "delete-bucket-lifecycle" in command
    assert "Rules" not in command


def test_a_bucket_with_no_expiry_rule_needs_no_suspension():
    steps = F.steps(snap_with([trail()], {"logs": []}))
    assert not _of(steps, F.SUSPEND_EXPIRY)


def test_an_unreadable_lifecycle_is_treated_as_expiring():
    """Not knowing is handled as the worse case, since the cost of a needless
    suspension is nothing and the cost of a missed one is the evidence."""
    steps = F.steps(snap_with([trail()], {"logs": None}))
    assert _of(steps, F.SUSPEND_EXPIRY)
    assert "could not be read" in _of(steps, F.SUSPEND_EXPIRY)[0]["why"]


def test_a_disabled_rule_does_not_trigger_a_suspension():
    steps = F.steps(snap_with([trail()], {"logs": [
        {"id": "a", "status": "Disabled", "expiration_days": 7}]}))
    assert not _of(steps, F.SUSPEND_EXPIRY)


# --------------------------------------------------------------------- order

def test_versioning_comes_before_the_object_lock():
    """The lock needs versioning, so the order is a dependency."""
    steps = F.steps(snap_with([trail()], {"logs": []}))
    versioning = _of(steps, F.PRESERVE_VERSIONS)[0]["order"]
    lock = _of(steps, F.LOCK)[0]["order"]
    assert versioning < lock


def test_the_lock_is_last():
    steps = F.steps(snap_with(
        [trail(group="arn:aws:logs:x:1:log-group:ct:*")],
        {"logs": [{"id": "a", "status": "Enabled", "expiration_days": 30}]},
        stores=[{"arn": "a", "name": "lake", "retention_days": 90}]))
    assert steps[-1]["what"] == F.LOCK


# ------------------------------------------------------------ irreversibility

def test_only_the_lock_is_irreversible():
    steps = F.steps(snap_with([trail()], {"logs": [
        {"id": "a", "status": "Enabled", "expiration_days": 30}]}))
    irreversible = [s for s in steps if not s["reversible"]]
    assert [s["what"] for s in irreversible] == [F.LOCK]


def test_the_lock_says_versioning_can_never_be_suspended_again():
    """The irreversibility is at the bucket level, not per object."""
    why = _of(F.steps(snap_with([trail()], {"logs": []})), F.LOCK)[0]["why"]
    assert "cannot be disabled" in why
    assert "never be suspended" in why


def test_governance_is_the_default_mode():
    """COMPLIANCE cannot be lifted by anyone, so it is not a default.

    A log bucket locked in COMPLIANCE during an incident leaves the client
    paying to store logs they cannot remove for the whole period.
    """
    command = _of(F.steps(snap_with([trail()], {"logs": []})),
                  F.LOCK)[0]["command"]
    assert "GOVERNANCE" in command


def test_compliance_is_available_and_says_what_it_costs():
    steps = F.steps(snap_with([trail()], {"logs": []}),
                    lock_mode=F.COMPLIANCE)
    step = _of(steps, F.LOCK)[0]
    assert "COMPLIANCE" in step["command"]
    assert "account root" in step["why"]


# ------------------------------------------------------------------- coverage

def test_a_server_access_log_bucket_is_frozen_too():
    """The second source that names object keys has its own destination."""
    snap = snap_with([trail()], {"logs": [], "access-logs": []},
                     access_logging={"data": {"enabled": True,
                                              "target_bucket": "access-logs"}})
    targets = {s["target"] for s in F.steps(snap)}
    assert "access-logs" in targets


def test_a_short_event_data_store_retention_is_extended():
    steps = F.steps(snap_with(stores=[
        {"arn": "arn:x", "name": "lake", "retention_days": 90}]))
    assert _of(steps, F.STOP_THE_CLOCK)
    assert "2555" in _of(steps, F.STOP_THE_CLOCK)[0]["command"]


def test_a_long_event_data_store_retention_is_left_alone():
    steps = F.steps(snap_with(stores=[
        {"arn": "arn:x", "name": "lake", "retention_days": 3000}]))
    assert not _of(steps, F.STOP_THE_CLOCK)


def test_an_account_with_no_log_destination_says_so():
    """An empty plan must not read as nothing needing protection."""
    result = F.plan(snap_with())
    assert result["steps"] == []
    assert any("no trail" in g for g in result["gaps"])
