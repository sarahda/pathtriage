"""The narrow first run, and the four ways a verdict goes wrong.

`check` answers one question about one store: could a breach touching it be
narrowed. Saying yes when the answer is no is the only failure that causes
harm, so each test below is a configuration that looks like coverage and is
not.

Run:  python3 -m pytest tests/test_check.py -q
"""
from __future__ import annotations

import pytest

from pathtriage import check as C
from pathtriage import evidence as E
from pathtriage import snapshot as S

ARN = "arn:aws:s3:::customer-data"


def snap_with(trails=(), access_logging=None):
    snap = S.Snapshot(provider="aws", account="1", collected_at=S.now(),
                      regions=["ap-southeast-2"])
    snap.resources[ARN] = {"type": "AWS::S3::Bucket", "name": "customer-data",
                           "region": "ap-southeast-2", "resource_policy": None}
    snap.records = {"trails": list(trails), "event_data_stores": [],
                    "s3_access_logging": access_logging or {},
                    "log_bucket_lifecycle": {}}
    return snap


def trail(selectors, logging=True, validation=True, name="t", stopped=None):
    return {"arn": f"arn:aws:cloudtrail:x:1:trail/{name}", "name": name,
            "logging": logging, "log_file_validation": validation,
            "latest_stop_logging_time": stopped,
            "latest_start_logging_time": None, "selectors": selectors}


def advanced(arn_values=(ARN + "/",), read_only=None, category="Data",
             types=("AWS::S3::Object",)):
    fields = [{"Field": "eventCategory", "Equals": [category]}]
    if types:
        fields.append({"Field": "resources.type", "Equals": list(types)})
    if arn_values:
        fields.append({"Field": "resources.ARN", "StartsWith": list(arn_values)})
    if read_only is not None:
        fields.append({"Field": "readOnly", "Equals": [read_only]})
    return {"basic": None, "advanced": [{"Name": "s", "FieldSelectors": fields}]}


def basic(rw="All", values=(ARN + "/",), kind="AWS::S3::Object"):
    return {"basic": [{"ReadWriteType": rw, "DataResources":
                       [{"Type": kind, "Values": list(values)}]}],
            "advanced": None}


# ------------------------------------------------------------------- targets

@pytest.mark.parametrize("given", [
    "s3://customer-data", "customer-data", ARN, "s3://customer-data/",
])
def test_a_store_can_be_named_the_way_people_type_it(given):
    service, arn, name = C.parse_target(given)
    assert (service, arn, name) == ("s3", ARN, "customer-data")


def test_something_that_is_not_a_store_reference_is_refused():
    with pytest.raises(ValueError):
        C.parse_target("not a store")


# -------------------------------------------------- coverage that is not cover

def test_no_trail_means_an_absent_event_proves_nothing():
    answer = C.verdict_for(snap_with(), ARN, "s3")
    assert answer["verdict"] == C.NONE
    assert answer["can_rule_out"] is False


def test_a_write_only_selector_cannot_rule_out_a_read():
    """The failure that reads most like coverage.

    A trail is on, the bucket is named, data events are selected. None of it
    says anything about whether data was read.
    """
    answer = C.verdict_for(snap_with([trail(basic(rw="WriteOnly"))]), ARN, "s3")
    assert answer["verdict"] == C.NONE
    assert answer["can_rule_out"] is False
    assert "writes only" in answer["why"]


def test_a_read_only_selector_can_rule_out():
    answer = C.verdict_for(snap_with([trail(basic(rw="ReadOnly"))],
                                     {"customer-data": {"enabled": True}}),
                           ARN, "s3")
    assert answer["can_rule_out"] is True
    assert answer["verdict"] == C.FULL


def test_a_stopped_trail_cannot_rule_out():
    answer = C.verdict_for(
        snap_with([trail(basic(), logging=False)]), ARN, "s3")
    assert answer["verdict"] == C.NONE
    assert "stopped" in answer["why"]


def test_unreadable_selectors_leave_the_verdict_unsettled():
    """Not readable is not the same as not covered."""
    blind = trail({"basic": None, "advanced": None})
    answer = C.verdict_for(snap_with([blind]), ARN, "s3")
    assert answer["verdict"] == C.UNKNOWN
    assert answer["can_rule_out"] is False


def test_a_selector_for_another_bucket_does_not_cover_this_one():
    other = advanced(arn_values=("arn:aws:s3:::somewhere-else/",))
    answer = C.verdict_for(snap_with([trail(other)]), ARN, "s3")
    assert answer["verdict"] == C.NONE


def test_a_management_event_selector_is_not_data_event_coverage():
    """Management events show the bucket was touched, never which object."""
    mgmt = advanced(category="Management", types=None, arn_values=None)
    answer = C.verdict_for(snap_with([trail(mgmt)]), ARN, "s3")
    assert answer["verdict"] == C.NONE


def test_an_account_wide_selector_covers_this_bucket():
    """A selector naming the type and no ARN covers every bucket."""
    wide = advanced(arn_values=None)
    answer = C.verdict_for(snap_with([trail(wide)],
                                     {"customer-data": {"enabled": True}}),
                           ARN, "s3")
    assert answer["can_rule_out"] is True


def test_read_only_false_in_an_advanced_selector_is_write_only():
    answer = C.verdict_for(snap_with([trail(advanced(read_only="false"))]),
                           ARN, "s3")
    assert answer["verdict"] == C.NONE


# ---------------------------------------------------- narrowing to the record

def test_data_events_alone_name_objects():
    """Data events carry requestParameters.key, so they reach object level.

    Server access logging adds bytes and covers access data events miss, but
    it is not what makes object naming possible.
    """
    answer = C.verdict_for(snap_with([trail(basic())]), ARN, "s3")
    assert answer["resolution"] == C.OBJECT_KEY
    assert answer["can_name_objects"] is True
    assert answer["verdict"] == C.FULL


def test_volume_evidence_bounds_without_naming():
    """The rung that keeps the tool useful where nothing was turned on.

    Partial narrows a breach to a store and not to a person, which is the
    difference between notifying a segment and notifying everyone.
    """
    snap = snap_with()
    snap.records["cost_and_usage"] = [
        {"name": "daily", "time_unit": "DAILY", "resources_included": True,
         "delivering": True}]
    answer = C.verdict_for(snap, ARN, "s3")
    assert answer["resolution"] == C.VOLUME
    assert answer["can_rule_out"] is True
    assert answer["can_name_objects"] is False
    assert answer["verdict"] == C.PARTIAL
    # The granularity comes from the report's own TimeUnit, not a constant.
    assert any("daily granularity" in limit for limit in answer["limits"])


def test_with_server_access_logging_the_verdict_is_full():
    answer = C.verdict_for(
        snap_with([trail(basic())], {"customer-data": {"enabled": True}}),
        ARN, "s3")
    assert answer["verdict"] == C.FULL


# ---------------------------------------------------------------- the command

def test_the_command_exits_one_when_a_store_cannot_be_narrowed(tmp_path, capsys):
    from pathtriage.cli.main import main
    path = str(tmp_path / "s.json")
    S.write(snap_with(), path)
    assert main(["check", "s3://customer-data", "--snapshot", path]) == 1
    out = capsys.readouterr().out
    assert "can exclude:       NO" in out
    assert "notification set" in out
    # The ladder is printed even when every rung is empty, so the operator
    # sees which sources were looked for rather than only that none was found.
    for rung in (C.OBJECT_KEY, C.REQUEST, C.VOLUME):
        assert rung in out


def test_the_command_exits_zero_when_a_store_can_be_narrowed(tmp_path, capsys):
    from pathtriage.cli.main import main
    path = str(tmp_path / "s.json")
    S.write(snap_with([trail(basic())], {"customer-data": {"enabled": True}}),
            path)
    assert main(["check", "s3://customer-data", "--snapshot", path]) == 0
    assert "FULL" in capsys.readouterr().out


def test_the_command_needs_far_fewer_permissions_than_a_full_gather():
    from pathtriage.collect import aws, resources, records
    whole = set(aws.NEEDED) | set(resources.NEEDED) | set(records.NEEDED)
    assert len(C.NEEDED_S3) < len(whole) / 3, (
        "the narrow run has to be narrow, or it dies in the same approval "
        "queue as a full gather")


# ------------------------------------------- unread is not the same as absent

def test_an_unread_volume_source_is_not_reported_as_absent():
    """The bottom rung is the one that always exists, so "not read" and "not
    configured" have to be different answers."""
    snap = snap_with()
    snap.records["cost_and_usage"] = None
    snap.records["flow_logs"] = None
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.VOLUME)
    assert "not read" in rung["why"]


def test_a_read_account_with_no_volume_source_says_so():
    snap = snap_with()
    snap.records["cost_and_usage"] = []
    snap.records["flow_logs"] = []
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.VOLUME)
    assert "neither is configured" in rung["why"]


def test_a_report_that_is_not_delivering_is_not_evidence():
    snap = snap_with()
    snap.records["cost_and_usage"] = [
        {"name": "monthly", "time_unit": "DAILY", "resources_included": True,
         "delivering": False, "last_status": "ERROR_NO_BUCKET"}]
    snap.records["flow_logs"] = []
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.VOLUME)
    assert rung["available"] is False
    assert "not delivering" in rung["why"]


def test_an_older_snapshot_keeps_the_verdict_it_had():
    """A snapshot written before the delivery field existed must not lose a
    rung, or two engagements stop comparing."""
    snap = snap_with()
    snap.records["cost_and_usage"] = [{"name": "daily",
                                       "resources_included": True}]
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.VOLUME)
    assert rung["available"] is True


def test_the_granularity_limit_is_read_not_assumed():
    snap = snap_with()
    snap.records["cost_and_usage"] = [
        {"name": "hourly", "time_unit": "HOURLY", "resources_included": True,
         "delivering": True}]
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.VOLUME)
    assert any("hourly granularity" in limit for limit in rung["limits"])


def test_an_unrecorded_granularity_is_flagged_not_guessed():
    snap = snap_with()
    snap.records["cost_and_usage"] = [
        {"name": "odd", "time_unit": "WEEKLY", "resources_included": True,
         "delivering": True}]
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.VOLUME)
    assert any("not settled" in limit for limit in rung["limits"])


def test_an_unread_distribution_list_is_not_reported_as_absent():
    snap = snap_with()
    snap.records["cloudfront"] = None
    rung = next(r for r in E.ladder(snap, ARN, "s3") if r["rung"] == E.REQUEST)
    assert "not settled" in rung["why"]
