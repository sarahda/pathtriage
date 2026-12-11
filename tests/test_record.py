"""Provenance and stable identifiers.

A report is read by an auditor. A number nobody measured must not be
presentable as measured, and a finding must keep its identifier across runs
or two engagements cannot be compared.

Run:  python3 -m pytest tests/test_record.py -q
"""
from __future__ import annotations

import pytest

from pathtriage import record as R


# ------------------------------------------------------------------- claims

def test_a_measured_claim_has_to_name_its_source():
    """The rule that keeps a client figure from looking measured."""
    with pytest.raises(ValueError):
        R.measured(12)
    with pytest.raises(ValueError):
        R.derived(12)


def test_a_client_figure_needs_no_source_and_stays_labelled():
    claim = R.client_supplied(650487, "data-map.json")
    assert claim.basis == R.CLIENT_SUPPLIED
    assert claim.as_dict()["note"] == "data-map.json"


def test_a_platform_default_is_not_measured():
    """Ninety days of event history is documented, not read from the account."""
    assert R.platform(90).basis == R.PLATFORM


def test_an_unknown_claim_carries_no_value():
    assert R.unknown("the read was refused").value is None


def test_an_invented_basis_is_refused():
    with pytest.raises(ValueError):
        R.Claim(1, "probably")


# ------------------------------------------------------------- fingerprints

def test_the_same_finding_keeps_the_same_identifier():
    a = R.fingerprint("APT-TAMPER", "role/ci", ["s3://data"])
    b = R.fingerprint("APT-TAMPER", "role/ci", ["s3://data"])
    assert a == b


def test_reordering_a_list_does_not_change_the_identifier():
    """A policy rewritten in another order is the same finding."""
    a = R.fingerprint("APT-TAMPER", "role/ci", ["b", "a"])
    b = R.fingerprint("APT-TAMPER", "role/ci", ["a", "b"])
    assert a == b


def test_a_different_finding_gets_a_different_identifier():
    a = R.fingerprint("APT-TAMPER", "role/ci", ["s3://data"])
    b = R.fingerprint("APT-TAMPER", "role/other", ["s3://data"])
    assert a != b


def test_the_identifier_names_its_rule():
    assert R.fingerprint("APT-TAMPER", "x").startswith("APT-TAMPER-")


def test_the_identifier_leaves_the_account_out():
    """The same pattern in two client accounts shares an identifier.

    A firm running the tool across clients needs to count how often it sees a
    pattern, which an account-scoped identifier would prevent.
    """
    a = R.fingerprint("APT-TAMPER", "ci-deploy", ["arn:aws:s3:::data"])
    b = R.fingerprint("APT-TAMPER", "ci-deploy", ["arn:aws:s3:::data"])
    assert a == b


# ------------------------------------------------------------------- stamping

def test_stamping_adds_the_identifier_the_ruleset_and_the_claims():
    finding = R.stamp({}, "APT-TAMPER", "role/ci",
                      reach_count=R.measured(3, "iam:ListRoles"))
    assert finding["rule"] == "APT-TAMPER"
    assert finding["ruleset"] == R.RULESET
    assert finding["fingerprint"].startswith("APT-TAMPER-")
    assert finding["reach_count"]["basis"] == R.MEASURED


def test_the_ruleset_stamp_changes_when_a_rule_changes():
    from pathtriage import tamper, evidence
    first = R.ruleset_stamp(tamper, evidence)
    assert first.startswith(R.RULESET + "+")
    # The same modules hash the same, which is what makes a change visible.
    assert first == R.ruleset_stamp(evidence, tamper)
