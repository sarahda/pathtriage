"""One run against a faked account, from gather to every verdict.

The unit tests build snapshots by hand, so they cannot catch a collector
that reads the wrong field name or drops a page. This builds an account
through the real boto3 client against moto, runs gather over it, and checks
that the verdicts come out of the collected snapshot rather than a fixture.

It is not a substitute for a run against a real account: moto answers with
its own idea of each API, so a shape only AWS returns is still unverified.
What it does cover is the path from client call to verdict.

Run:  python3 -m pytest tests/test_end_to_end.py -q
"""
from __future__ import annotations

import json
import os

import pytest

moto = pytest.importorskip("moto", reason="moto is needed to fake an account")

DATA = "acme-customer-data"
LOGS = "acme-trail-logs"
READS_DATA = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject"],
     "Resource": f"arn:aws:s3:::{DATA}/*"},
    {"Effect": "Allow", "Action": ["cloudtrail:StopLogging"],
     "Resource": "*"}]}
TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
     "Action": "sts:AssumeRole"}]}


@pytest.fixture
def snapshot():
    """An account with the shape the tool exists to report, collected."""
    for name, value in [("AWS_ACCESS_KEY_ID", "testing"),
                        ("AWS_SECRET_ACCESS_KEY", "testing"),
                        ("AWS_SESSION_TOKEN", "testing"),
                        ("AWS_DEFAULT_REGION", "us-east-1")]:
        os.environ[name] = value
    import boto3
    from moto import mock_aws

    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        ct = boto3.client("cloudtrail", region_name="us-east-1")

        s3.create_bucket(Bucket=DATA)
        s3.create_bucket(Bucket=LOGS)
        s3.put_bucket_lifecycle_configuration(
            Bucket=LOGS, LifecycleConfiguration={"Rules": [
                {"ID": "expire", "Status": "Enabled",
                 "Filter": {"Prefix": ""}, "Expiration": {"Days": 7}}]})

        iam.create_role(RoleName="ci-deploy", MaxSessionDuration=43200,
                        AssumeRolePolicyDocument=json.dumps(TRUST))
        iam.put_role_policy(RoleName="ci-deploy", PolicyName="deploy",
                            PolicyDocument=json.dumps(READS_DATA))
        iam.create_user(UserName="svc-reporting")
        iam.create_access_key(UserName="svc-reporting")

        ct.create_trail(Name="org-trail", S3BucketName=LOGS,
                        IsMultiRegionTrail=True, EnableLogFileValidation=True)
        ct.put_event_selectors(TrailName="org-trail", EventSelectors=[
            {"ReadWriteType": "All", "IncludeManagementEvents": True,
             "DataResources": [{"Type": "AWS::S3::Object",
                                "Values": [f"arn:aws:s3:::{DATA}/"]}]}])
        ct.start_logging(Name="org-trail")

        from pathtriage.collect.aws import gather
        yield gather(region="us-east-1", regions=["us-east-1"])


# ------------------------------------------------------------------ collection

def test_gather_reads_the_account_rather_than_failing_open(snapshot):
    assert snapshot.account
    assert len(snapshot.identities) == 2
    assert len(snapshot.resources) == 2


def test_a_policy_document_is_collected_not_just_its_name(snapshot):
    """The engine needs the document; a name tells it nothing."""
    role = next(i for i in snapshot.identities.values()
                if i["name"] == "ci-deploy")
    assert role["inline"]
    document = next(iter(role["inline"].values()))
    assert "Statement" in document


def test_an_unsupported_read_becomes_a_gap_rather_than_a_crash(snapshot):
    """moto has no event data store API, which is the same shape as a denial
    in a real account: the read has to be recorded, not skipped silently."""
    assert snapshot.gaps
    assert any("event data store" in g.what for g in snapshot.gaps)


def test_the_trail_selector_survives_collection(snapshot):
    trail = snapshot.records["trails"][0]
    assert trail["selectors"]["basic"]
    assert trail["log_file_validation"] is True


def test_the_log_bucket_lifecycle_is_collected(snapshot):
    rules = snapshot.records["log_bucket_lifecycle"][LOGS]
    assert [r["expiration_days"] for r in rules] == [7]


# -------------------------------------------------------------------- verdicts

def test_the_headline_finding_comes_out_of_the_collected_snapshot(snapshot):
    from pathtriage import tamper as T
    both = [r for r in T.findings(snapshot) if r["both"]]
    assert [r["name"] for r in both] == ["ci-deploy"]
    assert both[0]["fingerprint"].startswith("APT-TAMPER-")


def test_retention_is_read_from_the_log_bucket_not_assumed(snapshot):
    from pathtriage import blind as B
    kept = B.evidence_retention(snapshot)
    assert kept["days"] == 7
    assert kept["basis"] == B.MEASURED


def test_the_access_key_gives_an_unbounded_window(snapshot):
    from pathtriage import blind as B
    rows = B.worst(snapshot)
    assert rows[0]["name"] == "svc-reporting"
    assert rows[0]["bounded"] is False


def test_a_covered_store_reads_as_full(snapshot):
    from pathtriage import check as C
    answer = C.verdict_for(snapshot, f"arn:aws:s3:::{DATA}", "s3")
    assert answer["verdict"] == C.FULL
    assert answer["resolution"] == "object-key"


def test_a_window_older_than_the_collected_retention_is_not_full(snapshot):
    """The same store, the same trail, and a window the 7 day log cannot
    reach. The verdict has to move."""
    from pathtriage import blind as B
    from pathtriage import check as C
    kept = B.evidence_retention(snapshot)
    answer = C.verdict_for(snapshot, f"arn:aws:s3:::{DATA}", "s3",
                           window=("2026-08-01T00:00:00Z",
                                   "2026-08-15T00:00:00Z"),
                           retention_days=kept["days"])
    assert answer["can_rule_out"] is False
    assert answer["verdict"] == C.PARTIAL


def test_freeze_names_the_log_bucket_that_expires(snapshot):
    from pathtriage import freeze as F
    steps = F.steps(snapshot)
    assert any(s["what"] == F.SUSPEND_EXPIRY and s["target"] == LOGS
               for s in steps)


def test_the_snapshot_survives_a_round_trip(snapshot):
    import tempfile

    from pathtriage import snapshot as S
    with tempfile.NamedTemporaryFile(suffix=".json") as f:
        S.write(snapshot, f.name)
        again = S.read(f.name)
    assert again.account == snapshot.account
    assert len(again.identities) == len(snapshot.identities)
    assert len(again.gaps) == len(snapshot.gaps)


# --------------------------------------------- the lower rungs are collected

def test_a_read_source_with_nothing_in_it_is_an_empty_list(snapshot):
    """Read and empty, which is a different answer from not read."""
    assert snapshot.records["cloudfront"] == []
    assert snapshot.records["flow_logs"] == []


def test_a_source_that_could_not_be_read_stays_none_with_a_gap(snapshot):
    """moto has no Cost and Usage API, which is the shape of a denial in a
    real account. The bottom rung must not read as absent."""
    assert snapshot.records["cost_and_usage"] is None
    assert any("cost and usage" in g.what for g in snapshot.gaps)


def test_an_unread_bottom_rung_says_it_is_unsettled_not_absent(snapshot):
    from pathtriage import evidence as E
    rung = next(r for r in E.ladder(snapshot, f"arn:aws:s3:::{DATA}", "s3")
                if r["rung"] == E.VOLUME)
    assert rung["available"] is False
    assert "not read" in rung["why"]


def test_an_account_with_no_distribution_says_that_rather_than_unsettled(snapshot):
    from pathtriage import evidence as E
    rung = next(r for r in E.ladder(snapshot, f"arn:aws:s3:::{DATA}", "s3")
                if r["rung"] == E.REQUEST)
    assert "no distribution" in rung["why"]


def test_object_listings_are_off_unless_asked_for(snapshot):
    """An incident wants gather quick, and only the size argument needs the
    key listing."""
    assert snapshot.records["object_stats"] == {}
