"""The vendored policy engine, and the one thing vendoring puts at risk.

pathtriage/eval/iam.py is a copy of AgentPathTriage's iam_eval, taken because
that repository is frozen as a paper artifact and so cannot be a dependency.
A copy drifts, and the way a policy engine drifts quietly is by changing what
a wildcard matches, which no caller notices until a verdict is wrong.

The first test therefore pins glob_match against a plain fnmatch reference
over a few thousand generated pattern and value pairs. The reference is the
implementation the copy started from, so a change to the matching rules fails
here whether it arrives as an optimisation or as a fix.

The rest check that the engine answers the question PathTriage asks of it:
whether a named identity reaches a named resource, Deny included.

Run:  python3 -m pytest tests/test_eval_vendored.py -q
"""
from __future__ import annotations

import fnmatch
import itertools
import random

from pathtriage.eval import iam


def _reference(pattern, value):
    """glob_match as it was before the compilation cache."""
    if pattern is None or value is None:
        return False
    return fnmatch.fnmatchcase(str(value).lower(),
                               str(pattern).lower().replace("[", "[[]"))


def test_wildcard_matching_did_not_change_when_the_cache_was_added():
    patterns = ["*", "s3:*", "s3:Get*", "iam:PassRole", "*:Get*", "?3:GetObject",
                "arn:aws:s3:::b/*", "arn:aws:s3:::b[1]/x", "a[b", "", "*role*"]
    values = ["s3:GetObject", "iam:PassRole", "iam:passrole", "arn:aws:s3:::b/k",
              "a[b", "arn:aws:s3:::b[1]/x", "s3:ListBucket", ""]
    random.seed(0)
    for _ in range(300):
        patterns.append("".join(random.choice("ab*?:[") for _ in range(random.randint(0, 6))))
        values.append("".join(random.choice("ab:[") for _ in range(random.randint(0, 6))))
    wrong = [(p, v) for p, v in itertools.product(patterns, values)
             if _reference(p, v) != iam.glob_match(p, v)]
    assert not wrong, f"{len(wrong)} pattern/value pairs changed meaning, e.g. {wrong[:3]}"


def test_a_grant_is_read_from_the_document_and_not_the_policy_name():
    """The reason the engine was vendored at all.

    The collector PathTriage replaced kept policy names and no documents, so
    reach could only ever be guessed from a name. These two policies are named
    the same and allow different things.
    """
    allows = iam.parse_statements({"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::billing/*"}]})
    denies = iam.parse_statements({"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::other/*"}]})
    target = "arn:aws:s3:::billing/export.csv"
    assert iam.evaluate(allows, "s3:GetObject", target).allowed is True
    assert iam.evaluate(denies, "s3:GetObject", target).allowed is False


def test_an_explicit_deny_beats_an_allow():
    statements = iam.parse_statements({"Statement": [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::billing/*"}]})
    assert iam.evaluate(statements, "s3:GetObject", "arn:aws:s3:::other/k").allowed is True
    assert iam.evaluate(statements, "s3:GetObject", "arn:aws:s3:::billing/k").allowed is False


def test_a_trust_policy_names_who_may_become_the_role():
    """Trust entries are what makes an AssumeRole chain followable.

    A chain is how access arrives without the real actor appearing in the
    record, which is the case this tool exists to report, so the engine has to
    be able to read one.
    """
    entries = iam.trust_entries_from_policy({"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::210987654321:root"},
         "Action": "sts:AssumeRole"}]})
    assert entries and entries[0]["value"] == "arn:aws:iam::210987654321:root"


def test_the_engine_imports_nothing_but_the_standard_library():
    """Checked against the imports rather than the text of the file.

    The engine has to stay runnable wherever a snapshot can be read, so it
    must not pull in a cloud client or anything from the Terraform scanner it
    was copied out of. An earlier version of this test searched the source
    text and matched the ordinary word "requests" inside a comment, which is
    why the imports are parsed instead.
    """
    import ast
    import inspect

    allowed = {"fnmatch", "functools", "re", "datetime", "json", "math",
               "collections", "itertools", "string", "typing"}
    tree = ast.parse(inspect.getsource(iam))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    outside = sorted(imported - allowed)
    assert not outside, f"the vendored engine imports {outside}"
