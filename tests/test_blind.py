"""Credential life against evidence retention.

Two settings that are each defensible and together leave a span nothing can
be said about. The tests are written around the cases that produce a wrong
answer in the safe-looking direction: a credential that never expires read as
bounded, and a retention figure taken from a platform floor read as measured.

Run:  python3 -m pytest tests/test_blind.py -q
"""
from __future__ import annotations

from pathtriage import blind as B
from pathtriage import snapshot as S


def snap_with(identities=None, trails=(), stores=(), lifecycle=None):
    snap = S.Snapshot(provider="aws", account="1", collected_at=S.now())
    snap.identities = identities or {}
    snap.records = {"trails": list(trails), "event_data_stores": list(stores),
                    "s3_access_logging": {},
                    "log_bucket_lifecycle": lifecycle or {}}
    return snap


def user(name="u", keys=(("AKIA1", "Active"),)):
    return {"name": name, "kind": "user", "path": "/", "trust_policy": None,
            "attached": [], "inline": {}, "groups": [], "boundary_arn": None,
            "service_linked": False,
            "access_keys": [{"id": i, "status": s, "created": ""}
                            for i, s in keys]}


def role(name="r", seconds=3600):
    return {"name": name, "kind": "role", "path": "/", "trust_policy": None,
            "attached": [], "inline": {}, "groups": [], "boundary_arn": None,
            "service_linked": False, "max_session_duration": seconds}


# ------------------------------------------------------------ credential life

def test_an_active_access_key_has_no_expiry():
    """The case that makes the window unbounded.

    A key is valid until somebody deletes it, so a window opened by a stolen
    key has no upper bound and cannot be subtracted from.
    """
    life = B.credential_life(user())
    assert life["days"] is None
    assert life["basis"] == B.PLATFORM


def test_an_inactive_key_leaves_the_lifetime_unknown_not_unbounded():
    """A user with no active key may still hold a console password.

    Unknown is a coverage problem; unbounded is a finding. Reporting the first
    as the second inflates the report.
    """
    life = B.credential_life(user(keys=(("AKIA1", "Inactive"),)))
    assert life["basis"] == B.UNKNOWN
    window = B.blind_window(user(keys=(("AKIA1", "Inactive"),)),
                            B.evidence_retention(snap_with(),
                                                 kind=B.MANAGEMENT))
    assert window["bounded"] is None
    assert "cannot be computed" in window["why"]


def test_a_role_session_is_bounded_by_its_max_duration():
    life = B.credential_life(role(seconds=12 * 3600))
    assert life["days"] == 0.5
    assert life["basis"] == B.MEASURED


def test_a_role_without_a_stated_duration_falls_back_to_the_platform_default():
    identity = role()
    identity.pop("max_session_duration")
    life = B.credential_life(identity)
    assert life["basis"] == B.PLATFORM


# --------------------------------------------------------------- retention

def test_event_history_is_the_floor_for_management_events():
    """Ninety days is not configurable, so reporting it as measured is wrong."""
    kept = B.evidence_retention(snap_with(), kind=B.MANAGEMENT)
    assert kept["days"] == float(B.AWS_EVENT_HISTORY_DAYS)
    assert kept["basis"] == B.PLATFORM


def test_management_retention_is_not_offered_as_data_retention():
    """The safe-looking error this tool exists to prevent.

    Ninety days of management events says nothing about what data was read.
    An account with no data event source has no data evidence at all, and the
    answer has to be zero rather than ninety.
    """
    kept = B.evidence_retention(snap_with(), kind=B.DATA)
    assert kept["days"] == 0.0
    assert "no source of data events" in kept["what"]
    # The management source is still listed, so a report can show it was
    # considered and why it did not count.
    assert any(o["kind"] == B.MANAGEMENT for o in kept["considered"])


def test_a_longer_event_data_store_beats_the_floor():
    kept = B.evidence_retention(
        snap_with(stores=[{"name": "lake", "retention_days": 365}]),
        kind=B.MANAGEMENT)
    assert kept["days"] == 365.0
    assert kept["basis"] == B.MEASURED


def test_a_data_event_store_counts_as_data_retention():
    store = {"name": "lake", "retention_days": 365, "advanced_selectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}]}
    kept = B.evidence_retention(snap_with(stores=[store]), kind=B.DATA)
    assert kept["days"] == 365.0


def test_a_log_bucket_that_expires_nothing_is_unbounded_retention():
    snap = snap_with(trails=[{"name": "t", "log_bucket": "logs", "selectors": {
            "basic": [{"ReadWriteType": "All", "DataResources": [
                {"Type": "AWS::S3::Object", "Values": []}]}], "advanced": None}}],
                     lifecycle={"logs": []})
    kept = B.evidence_retention(snap)
    assert kept["days"] is None
    assert kept["basis"] == B.MEASURED


def test_the_shortest_expiry_rule_on_a_log_bucket_is_the_one_that_binds():
    snap = snap_with(trails=[{"name": "t", "log_bucket": "logs", "selectors": {
            "basic": [{"ReadWriteType": "All", "DataResources": [
                {"Type": "AWS::S3::Object", "Values": []}]}], "advanced": None}}],
                     lifecycle={"logs": [
                         {"id": "a", "status": "Enabled", "expiration_days": 30},
                         {"id": "b", "status": "Enabled", "expiration_days": 400}]})
    kept = B.evidence_retention(snap)
    assert any(o["days"] == 30.0 for o in kept["considered"])


def test_a_disabled_rule_does_not_bind():
    snap = snap_with(trails=[{"name": "t", "log_bucket": "logs", "selectors": {
            "basic": [{"ReadWriteType": "All", "DataResources": [
                {"Type": "AWS::S3::Object", "Values": []}]}], "advanced": None}}],
                     lifecycle={"logs": [
                         {"id": "a", "status": "Disabled", "expiration_days": 7}]})
    kept = B.evidence_retention(snap)
    assert kept["days"] is None


def test_every_source_considered_is_returned():
    """A report has to be able to show which source carried the claim."""
    snap = snap_with(stores=[{"name": "lake", "retention_days": 365}])
    kept = B.evidence_retention(snap, kind=B.MANAGEMENT)
    assert len(kept["considered"]) >= 2


# ------------------------------------------------------------- the product

def test_a_never_expiring_key_against_any_retention_is_unbounded():
    window = B.blind_window(user(), B.evidence_retention(snap_with(),
                                                         kind=B.MANAGEMENT))
    assert window["bounded"] is False
    assert window["days"] is None
    assert "no upper bound" in window["why"]


def test_a_credential_shorter_than_retention_leaves_no_gap():
    window = B.blind_window(role(seconds=3600),
                            B.evidence_retention(snap_with(),
                                                 kind=B.MANAGEMENT))
    assert window["days"] == 0.0
    assert window["bounded"] is True


def test_a_credential_outliving_retention_gives_the_gap_in_days():
    identity = role(seconds=90 * 86400)
    snap = snap_with(trails=[{"name": "t", "log_bucket": "logs"}],
                     lifecycle={"logs": [{"id": "a", "status": "Enabled",
                                          "expiration_days": 7}]})
    kept = {"days": 7.0, "basis": B.MEASURED, "what": "log bucket",
            "considered": []}
    window = B.blind_window(identity, kept)
    assert window["days"] == 83.0
    assert "83 days" in window["why"]


def test_unbounded_retention_covers_any_bounded_credential():
    kept = {"days": None, "basis": B.MEASURED, "what": "nothing expires",
            "considered": []}
    window = B.blind_window(role(seconds=12 * 3600), kept)
    assert window["days"] == 0.0
    assert window["bounded"] is True


def test_the_worst_identity_comes_first():
    snap = snap_with({"arn:aws:iam::1:user/u": user(),
                      "arn:aws:iam::1:role/r": role()})
    rows = B.worst(snap)
    assert rows[0]["kind"] == "user"
    assert rows[0]["bounded"] is False
