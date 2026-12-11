"""The two conditions that are about the whole window, not the present.

A trail that is logging now, with a selector that covers the store, looks
like a complete record. It supports an exclusion only if logging ran for the
whole window and the window still sits inside retention. These tests pin the
cases where the present state looks fine and the window is not covered,
because that is the direction a wrong answer goes: a scope drawn smaller
than it is.

Run:  python3 -m pytest tests/test_window_conditions.py -q
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from pathtriage import check as C
from pathtriage import evidence as E
from pathtriage import snapshot as S

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)
BUCKET = "arn:aws:s3:::acme-customer-data"


def at(days_ago, hours=0):
    return (NOW - timedelta(days=days_ago, hours=hours)).isoformat()


def trail(logging=True, started=at(400), stopped=None, validation=True):
    return {"arn": "arn:aws:cloudtrail:us-east-1:1:trail/org", "name": "org",
            "logging": logging, "log_bucket": "logs",
            "log_file_validation": validation,
            "latest_start_logging_time": started,
            "latest_stop_logging_time": stopped,
            "cloudwatch_log_group_arn": None, "kms_key_id": None,
            "log_bucket_prefix": None,
            "selectors": {"basic": [{
                "ReadWriteType": "All", "IncludeManagementEvents": True,
                "DataResources": [{"Type": "AWS::S3::Object",
                                   "Values": [BUCKET + "/"]}]}],
                "advanced": None}}


def snap_with(*trails):
    snap = S.Snapshot(provider="aws", account="1", collected_at=S.now())
    snap.resources = {BUCKET: {"service": "s3", "name": "acme-customer-data"}}
    snap.records = {"trails": list(trails), "event_data_stores": [],
                    "s3_access_logging": {}, "log_bucket_lifecycle": {}}
    return snap


WINDOW = (at(10), at(3))


# ----------------------------------------------------- logging over the window

def test_a_trail_running_through_the_window_supports_an_exclusion():
    answer = C.verdict_for(snap_with(trail()), BUCKET, "s3", WINDOW, now=NOW)
    assert answer["verdict"] == C.FULL
    assert answer["can_rule_out"] is True


def test_a_stop_inside_the_window_withdraws_the_exclusion():
    """Logging is on now and was off for part of the window, which is the
    case that reads as fully covered without this check."""
    answer = C.verdict_for(snap_with(trail(stopped=at(6))), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is False
    assert answer["verdict"] == C.PARTIAL
    assert any("stopped" in b for b in answer["blocks"])


def test_a_stop_before_the_window_leaves_the_exclusion_standing():
    answer = C.verdict_for(snap_with(trail(stopped=at(40))), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is True


def test_a_stop_after_the_window_leaves_the_exclusion_standing():
    answer = C.verdict_for(snap_with(trail(stopped=at(1))), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is True


def test_logging_that_began_mid_window_covers_only_part_of_it():
    answer = C.verdict_for(snap_with(trail(started=at(7))), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is False
    assert any("began" in b for b in answer["blocks"])


def test_logging_that_began_after_the_window_closed_covers_none_of_it():
    answer = C.verdict_for(snap_with(trail(started=at(1))), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is False
    assert any("only began" in b for b in answer["blocks"])


def test_an_unreadable_status_is_not_treated_as_covered():
    answer = C.verdict_for(snap_with(trail(logging=None)), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is False
    assert any("not settled" in b for b in answer["blocks"])


# ----------------------------------------------------- the window is retained

def test_a_window_inside_retention_supports_an_exclusion():
    answer = C.verdict_for(snap_with(trail()), BUCKET, "s3", WINDOW,
                           retention_days=90, now=NOW)
    assert answer["can_rule_out"] is True


def test_a_window_older_than_retention_has_no_record_left():
    """The 90 day figure is the one that invites this error: a window from
    four months ago against a 90 day record."""
    old = (at(120), at(110))
    answer = C.verdict_for(snap_with(trail()), BUCKET, "s3", old,
                           retention_days=90, now=NOW)
    assert answer["can_rule_out"] is False
    assert any("reaches back" in b for b in answer["blocks"])


def test_unbounded_retention_covers_any_window():
    old = (at(900), at(880))
    answer = C.verdict_for(snap_with(trail(started=at(1000))), BUCKET, "s3",
                           old, retention_days=None, now=NOW)
    assert answer["can_rule_out"] is True


# -------------------------------------------------------- log file validation

def test_validation_off_withdraws_the_exclusion_by_default():
    """A log nobody can show to be unedited is the one an investigation gets
    challenged on."""
    answer = C.verdict_for(snap_with(trail(validation=False)), BUCKET, "s3",
                           WINDOW, now=NOW)
    assert answer["can_rule_out"] is False
    assert any("unedited" in b for b in answer["blocks"])


def test_the_operator_can_accept_an_unvalidated_log():
    answer = C.verdict_for(snap_with(trail(validation=False)), BUCKET, "s3",
                           WINDOW, now=NOW, allow_unverified=True)
    assert answer["can_rule_out"] is True
    assert any("unedited" in limit for limit in answer["limits"])


# ------------------------------------------------------------- without a window

def test_without_a_window_the_verdict_says_what_was_not_checked():
    """The old call still works and does not claim more than it checked."""
    answer = C.verdict_for(snap_with(trail(stopped=at(6))), BUCKET, "s3")
    assert answer["verdict"] == C.FULL
    assert any("pass a window" in limit for limit in answer["limits"])


def test_a_malformed_window_is_not_read_as_full_coverage():
    answer = C.verdict_for(snap_with(trail()), BUCKET, "s3",
                           ("not a date", "nor this"), now=NOW)
    assert answer["can_rule_out"] is False


# ------------------------------------------------------------- several reasons

def test_every_broken_condition_is_reported_not_just_the_first():
    broken = E.window_conditions(trail(started=at(7), stopped=at(5)),
                                 (at(10), at(3)), retention_days=2, now=NOW)
    assert len(broken) == 3
