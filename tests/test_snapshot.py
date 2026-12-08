"""The gather and analyze split, and the promise each half makes.

Two promises are worth tests rather than documentation.

`analyze` makes no network calls. The whole point of handing someone a
snapshot instead of credentials is that the analysis cannot reach the account,
so the test takes the socket away and runs the command. A later change that
quietly adds a lookup fails here rather than in front of an operator who
believed the tool was offline.

A denied read becomes a recorded gap. This tool reports how much of an account
could not be scoped, so an unread permission and an absent risk must never
look alike. The collector is run against a client that refuses calls, and the
test requires that the refusals arrive in the snapshot rather than ending the
run or vanishing.

Run:  python3 -m pytest tests/test_snapshot.py -q
"""
from __future__ import annotations

import json
import socket

import pytest

from pathtriage import snapshot as S
from pathtriage.cli.main import main


# --------------------------------------------------------------- the contract

def test_a_snapshot_round_trips(tmp_path):
    snap = S.Snapshot(provider="aws", account="111111111111",
                      collected_at=S.now(), regions=["ap-southeast-2"])
    snap.identities["arn:aws:iam::111111111111:role/r"] = {
        "name": "r", "kind": "role", "path": "/", "trust_policy": None,
        "attached": [], "inline": {}, "groups": [], "boundary_arn": None,
        "service_linked": False}
    snap.gap("role trust policy", "r", S.DENIED, "AccessDenied: no")
    path = str(tmp_path / "s.json")
    S.write(snap, path)
    back = S.read(path)
    assert back.account == snap.account
    assert back.identities == snap.identities
    assert [(g.what, g.scope, g.reason) for g in back.gaps] == \
           [("role trust policy", "r", S.DENIED)]


def test_a_snapshot_from_another_schema_is_refused(tmp_path):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"schema": "pathtriage.snapshot/99",
                                "provider": "aws", "account": "1",
                                "collected_at": "now"}))
    with pytest.raises(S.Unreadable) as e:
        S.read(str(path))
    assert "pathtriage.snapshot/99" in str(e.value)


def test_a_file_that_is_not_a_snapshot_is_refused(tmp_path):
    path = tmp_path / "s.json"
    path.write_text("[1, 2, 3]")
    with pytest.raises(S.Unreadable):
        S.read(str(path))


def test_a_snapshot_missing_what_it_describes_is_refused(tmp_path):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"schema": S.SCHEMA, "provider": "aws"}))
    with pytest.raises(S.Unreadable) as e:
        S.read(str(path))
    assert "account" in str(e.value)


# ------------------------------------------------- analyze touches no network

def test_analyze_makes_no_network_calls(tmp_path, monkeypatch, capsys):
    snap = S.Snapshot(provider="aws", account="111111111111",
                      collected_at=S.now())
    snap.identities["arn:aws:iam::111111111111:user/u"] = {
        "name": "u", "kind": "user", "path": "/", "trust_policy": None,
        "attached": [], "inline": {}, "groups": [], "boundary_arn": None,
        "service_linked": False}
    snap.gap("scoping verdict", "account", S.NOT_COLLECTED, "")
    path = str(tmp_path / "s.json")
    S.write(snap, path)

    def refuse(*a, **k):
        raise AssertionError("analyze opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

    assert main(["analyze", path]) == 0
    out = capsys.readouterr().out
    assert "111111111111" in out
    assert "could not read" in out


def test_analyze_refuses_a_snapshot_it_cannot_read(tmp_path, capsys):
    path = tmp_path / "s.json"
    path.write_text("{}")
    assert main(["analyze", str(path)]) == 2


def test_analyze_says_no_path_carries_a_verdict_yet(tmp_path, capsys):
    """The absence of a verdict is stated, not left to be inferred.

    A reader who sees an empty path table and no explanation concludes the
    account is clean, which is the one conclusion this tool must not invite
    before the recording layer runs.
    """
    snap = S.Snapshot(provider="aws", account="1", collected_at=S.now())
    path = str(tmp_path / "s.json")
    S.write(snap, path)
    main(["analyze", path])
    out = capsys.readouterr().out
    assert "carries a verdict yet" in out


# --------------------------------------------- a denial becomes a recorded gap

class RefusingIam:
    """An IAM client that answers the listings and refuses the documents."""

    def __init__(self, refuse_on=()):
        self.refuse_on = set(refuse_on)
        self.seen = []

    def _maybe_refuse(self, op):
        self.seen.append(op)
        if op in self.refuse_on:
            from botocore.exceptions import ClientError
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": f"no {op}"}}, op)

    def get_paginator(self, op):
        client = self

        class P:
            def paginate(self, **kwargs):
                client._maybe_refuse(op)
                if op == "list_users":
                    return iter([{"Users": [
                        {"UserName": "u", "Arn": "arn:aws:iam::1:user/u", "Path": "/"}]}])
                if op == "list_roles":
                    return iter([{"Roles": [
                        {"RoleName": "r", "Arn": "arn:aws:iam::1:role/r", "Path": "/",
                         "AssumeRolePolicyDocument": {"Statement": []}}]}])
                return iter([{"Groups": []}])

        return P()

    def list_groups_for_user(self, **k):
        self._maybe_refuse("list_groups_for_user")
        return {"Groups": []}

    def list_attached_user_policies(self, **k):
        self._maybe_refuse("list_attached_user_policies")
        return {"AttachedPolicies": []}

    def list_attached_role_policies(self, **k):
        self._maybe_refuse("list_attached_role_policies")
        return {"AttachedPolicies": []}

    def list_user_policies(self, **k):
        self._maybe_refuse("list_user_policies")
        return {"PolicyNames": ["inline-one"]}

    def list_role_policies(self, **k):
        self._maybe_refuse("list_role_policies")
        return {"PolicyNames": []}

    def get_user_policy(self, **k):
        self._maybe_refuse("get_user_policy")
        return {"PolicyDocument": {"Statement": []}}


class EmptyService:
    """A service client that answers every listing with nothing.

    The identity tests are about the identity half of the snapshot, so the
    store and evidence collectors are given an account with no stores rather
    than being switched off. Switching them off would let a crash in either
    one pass unnoticed in every identity test.
    """

    region_name = None

    def get_paginator(self, op):
        class P:
            def paginate(self_inner, **kwargs):
                return iter([{}])
        return P()

    def list_buckets(self, **k):
        return {"Buckets": []}

    def describe_regions(self, **k):
        return {"Regions": [{"RegionName": "ap-southeast-2"}]}

    def describe_trails(self, **k):
        return {"trailList": []}


class FakeSession:
    region_name = "ap-southeast-2"

    def __init__(self, iam):
        self._iam = iam

    def client(self, name, region_name=None):
        if name == "iam":
            return self._iam
        if name == "sts":
            class Sts:
                def get_caller_identity(self_inner):
                    return {"Account": "111111111111"}
            return Sts()
        return EmptyService()


def _collector(iam):
    from pathtriage.collect.aws import AwsCollector
    return AwsCollector(FakeSession(iam))


def test_a_refused_document_is_a_gap_and_not_a_crash():
    iam = RefusingIam(refuse_on={"get_user_policy"})
    snap = _collector(iam).collect()
    assert snap.identities, "the collection stopped instead of carrying on"
    denied = [g for g in snap.gaps if g.reason == S.DENIED]
    assert any("inline policy document" in g.what for g in denied)


def test_a_refused_listing_does_not_hide_the_rest_of_the_account():
    iam = RefusingIam(refuse_on={"list_users"})
    snap = _collector(iam).collect()
    assert any(i["kind"] == "role" for i in snap.identities.values()), \
        "a refused user listing took the roles with it"
    assert any(g.what == "user list" for g in snap.gaps)


def test_the_absence_of_a_verdict_is_recorded_rather_than_implied():
    """A snapshot holding both halves must not read as a clean verdict.

    Once reach and evidence settings sit side by side in one file, a reader
    will take the absence of findings for a finding of nothing. The gap is
    what stops that reading.
    """
    snap = _collector(RefusingIam()).collect()
    assert any(g.reason == S.NOT_COLLECTED and "verdict" in g.what
               for g in snap.gaps)


def test_a_service_linked_role_is_kept_and_marked():
    """Service-linked roles hold permissions, so they are collected.

    The previous collector skipped them to keep a diagram small. Leaving them
    out undercounts the identities that can reach a resource, which is the
    number this tool reports.
    """
    class WithServiceLinked(RefusingIam):
        def get_paginator(self, op):
            outer = super().get_paginator(op)
            if op != "list_roles":
                return outer

            class P:
                def paginate(self_inner, **kwargs):
                    return iter([{"Roles": [
                        {"RoleName": "svc", "Arn": "arn:aws:iam::1:role/svc",
                         "Path": "/aws-service-role/", "AssumeRolePolicyDocument":
                             {"Statement": []}}]}])

            return P()

    snap = _collector(WithServiceLinked()).collect()
    linked = [i for i in snap.identities.values() if i["kind"] == "role"]
    assert linked and linked[0]["service_linked"] is True
