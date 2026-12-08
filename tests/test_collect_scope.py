"""The two collectors that decide whether a breach could be scoped.

The tool exists to answer one question after a compromise: which data can be
shown to have been safe, and which cannot. Everything tested here is a way
that question gets answered wrongly in the safe direction, which is the only
direction that causes harm. A store missing from the snapshot reads as a store
with no exposure. A trail whose selectors could not be read reads as a trail
covering nothing. A log that expired reads the same as a log that recorded no
access. Each of those is a test below.

Run:  python3 -m pytest tests/test_collect_scope.py -q
"""
from __future__ import annotations

import datetime

import pytest

from pathtriage import snapshot as S
from pathtriage.collect.aws import AwsCollector


class ClientError(Exception):
    """Raised by the fakes with the shape botocore uses."""


def _client_error(code, message="no"):
    from botocore.exceptions import ClientError as Real
    return Real({"Error": {"Code": code, "Message": message}}, "Op")


class FakeS3:
    def __init__(self, buckets=(), policy_codes=None, logging_on=()):
        self.buckets = list(buckets)
        self.policy_codes = policy_codes or {}
        self.logging_on = set(logging_on)

    def list_buckets(self, **k):
        return {"Buckets": [{"Name": b} for b in self.buckets]}

    def get_bucket_location(self, Bucket):
        return {"LocationConstraint": "ap-southeast-2"}

    def get_bucket_policy(self, Bucket):
        code = self.policy_codes.get(Bucket)
        if code:
            raise _client_error(code)
        return {"Policy": '{"Statement":[{"Effect":"Allow",'
                          '"Principal":{"AWS":"arn:aws:iam::999:root"},'
                          '"Action":"s3:GetObject"}]}'}

    def get_bucket_logging(self, Bucket):
        if Bucket in self.logging_on:
            return {"LoggingEnabled": {"TargetBucket": "logs",
                                       "TargetPrefix": "x/"}}
        return {}

    def get_bucket_lifecycle_configuration(self, Bucket):
        raise _client_error("NoSuchLifecycleConfiguration")


class FakeCloudTrail:
    def __init__(self, trails=(), selectors_denied=False):
        self.trails = list(trails)
        self.selectors_denied = selectors_denied

    def describe_trails(self, **k):
        return {"trailList": self.trails}

    def get_trail_status(self, Name):
        return {"IsLogging": True,
                "LatestStopLoggingTime": datetime.datetime(2026, 11, 14, 3, 0),
                "LatestStartLoggingTime": datetime.datetime(2026, 11, 14, 9, 0)}

    def get_event_selectors(self, TrailName):
        if self.selectors_denied:
            raise _client_error("AccessDenied")
        return {"EventSelectors": [{"ReadWriteType": "WriteOnly",
                                    "IncludeManagementEvents": True,
                                    "DataResources": []}],
                "AdvancedEventSelectors": None}

    def get_paginator(self, op):
        class P:
            def paginate(self_inner, **kwargs):
                return iter([{"EventDataStores": []}])
        return P()


class EmptyIam:
    def get_paginator(self, op):
        class P:
            def paginate(self_inner, **kwargs):
                return iter([{}])
        return P()


class Session:
    region_name = "ap-southeast-2"

    def __init__(self, s3=None, ct=None, overrides=None):
        self._s3 = s3 or FakeS3()
        self._ct = ct or FakeCloudTrail()
        self._overrides = overrides or {}

    def client(self, name, region_name=None):
        if name in self._overrides:
            return self._overrides[name]
        if name == "iam":
            return EmptyIam()
        if name == "s3":
            return self._s3
        if name == "cloudtrail":
            return self._ct
        if name == "sts":
            class Sts:
                def get_caller_identity(self_inner):
                    return {"Account": "111111111111"}
            return Sts()
        if name == "ec2":
            class Ec2:
                def describe_regions(self_inner, **k):
                    return {"Regions": [{"RegionName": "ap-southeast-2"}]}
            return Ec2()

        class Nothing:
            def get_paginator(self_inner, op):
                class P:
                    def paginate(self_inner2, **kwargs):
                        return iter([{}])
                return P()
        return Nothing()


def _collect(session):
    return AwsCollector(session).collect()


# ------------------------------------------------------------------- the stores

def test_a_bucket_and_its_resource_policy_reach_the_snapshot():
    snap = _collect(Session(s3=FakeS3(buckets=["billing-exports"])))
    arn = "arn:aws:s3:::billing-exports"
    assert arn in snap.resources
    store = snap.resources[arn]
    assert store["type"] == "AWS::S3::Bucket"
    assert store["region"] == "ap-southeast-2"
    # The policy admits an external account. Reach computed from IAM alone
    # would miss that identity entirely.
    assert store["resource_policy"]["Statement"][0]["Principal"]["AWS"]


def test_a_bucket_with_no_policy_is_a_fact_and_not_a_gap():
    """An absent policy settles the reach question; a refused read does not."""
    snap = _collect(Session(s3=FakeS3(buckets=["plain"],
                                      policy_codes={"plain": "NoSuchBucketPolicy"})))
    assert snap.resources["arn:aws:s3:::plain"]["resource_policy"] is None
    assert not [g for g in snap.gaps if g.what == "bucket policy"]


def test_a_refused_bucket_policy_is_a_gap():
    snap = _collect(Session(s3=FakeS3(buckets=["secret"],
                                      policy_codes={"secret": "AccessDenied"})))
    denied = [g for g in snap.gaps if g.what == "bucket policy"]
    assert denied and denied[0].reason == S.DENIED
    # The bucket is still in the snapshot. Dropping it would hide a store
    # whose exposure is unknown, which is worse than recording the unknown.
    assert "arn:aws:s3:::secret" in snap.resources


# ----------------------------------------------------------------- the evidence

TRAIL = {"TrailARN": "arn:aws:cloudtrail:ap-southeast-2:111111111111:trail/t",
         "Name": "t", "HomeRegion": "ap-southeast-2",
         "IsMultiRegionTrail": True, "LogFileValidationEnabled": False,
         "IncludeGlobalServiceEvents": True, "S3BucketName": "logs"}


def test_a_trail_keeps_the_time_it_stopped_logging():
    """A stop inside an incident window changes what an absent event means.

    With the trail running, an absent event can mean no access. With the trail
    stopped for part of the window, an absent event means no recording, and
    nothing about the window can be ruled out.
    """
    snap = _collect(Session(ct=FakeCloudTrail(trails=[TRAIL])))
    trail = snap.records["trails"][0]
    assert trail["logging"] is True
    assert trail["latest_stop_logging_time"].startswith("2026-11-14T03:00")
    assert trail["latest_start_logging_time"].startswith("2026-11-14T09:00")


def test_a_write_only_selector_is_kept_as_written():
    """Read inclusion decides whether a read could ever have been recorded.

    A trail logging writes only proves nothing about whether data was read,
    so the ReadWriteType has to survive into the snapshot rather than being
    flattened into a yes or no for coverage.
    """
    snap = _collect(Session(ct=FakeCloudTrail(trails=[TRAIL])))
    basic = snap.records["trails"][0]["selectors"]["basic"]
    assert basic[0]["ReadWriteType"] == "WriteOnly"


def test_unreadable_selectors_are_a_gap_and_not_an_absence_of_coverage():
    snap = _collect(Session(ct=FakeCloudTrail(trails=[TRAIL],
                                              selectors_denied=True)))
    gaps = [g for g in snap.gaps if g.what == "trail event selectors"]
    assert gaps and gaps[0].reason == S.DENIED
    assert snap.records["trails"][0]["selectors"] == {"basic": None,
                                                     "advanced": None}


def test_log_file_validation_is_recorded():
    """Whether the log itself can be shown not to have been edited.

    The dispute after a breach is often about what the log does not contain,
    and without validation that claim cannot be supported.
    """
    snap = _collect(Session(ct=FakeCloudTrail(trails=[TRAIL])))
    assert snap.records["trails"][0]["log_file_validation"] is False


def test_server_access_logging_is_collected_per_bucket():
    """The only source that names the object key for some kinds of access.

    A bucket with data events and no server access logging can show that
    something was read and not which records, which narrows a breach to a
    bucket but not to a person.
    """
    session = Session(s3=FakeS3(buckets=["a", "b"], logging_on=["a"]))
    snap = _collect(session)
    logging = snap.records["s3_access_logging"]
    assert logging["a"]["enabled"] is True
    assert logging["b"]["enabled"] is False


# -------------------------------------------------- failures stay recoverable

def test_a_client_missing_an_operation_is_a_gap_and_not_a_crash():
    """An older client library must not end the collection.

    A consultant runs gather in whatever environment the engagement provides.
    If a newer operation is absent from an older botocore, the run has to come
    back with a snapshot and a recorded gap, not a traceback.
    """
    class Ancient:
        def list_buckets(self, **k):
            return {"Buckets": [{"Name": "x"}]}

        def get_bucket_location(self, Bucket):
            return {"LocationConstraint": "ap-southeast-2"}
        # get_bucket_policy and get_bucket_logging are simply absent

    snap = _collect(Session(overrides={"s3": Ancient()}))
    assert "arn:aws:s3:::x" in snap.resources
    failed = [g for g in snap.gaps if g.reason == S.FAILED]
    assert failed, "a missing operation was not recorded as a gap"
    assert any("AttributeError" in g.detail for g in failed)


def test_a_refused_region_list_says_the_snapshot_is_partial():
    """Stores outside the walked Regions are absent, and that must be said."""
    class NoRegions:
        def describe_regions(self, **k):
            raise _client_error("AccessDenied")

    snap = _collect(Session(overrides={"ec2": NoRegions()}))
    gaps = [g for g in snap.gaps if g.what == "region list"]
    assert gaps
    assert any("not in this snapshot" in g.detail for g in gaps)
