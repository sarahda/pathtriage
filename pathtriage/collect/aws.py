"""Read an AWS account into a snapshot. Read-only IAM and STS calls.

Every call is wrapped: the identity running `gather` is often limited, and one
denial must not end the collection.

Collected beyond names, each because the reach count is wrong without it:
policy documents (a name cannot say what is allowed), trust policies (an
AssumeRole chain is how access arrives without the actor appearing in the
record), groups (a user inherits group policies), boundaries (a cap on what a
policy grants), and service-linked roles, which an earlier version skipped and
which hold permissions like any other role.
"""
from __future__ import annotations

import json
import urllib.parse

from pathtriage import snapshot as S

# Permissions this collector needs, named here so `gather` can tell an
# operator what to grant rather than leaving them to read denials one by one.
NEEDED = (
    "sts:GetCallerIdentity",
    "iam:ListUsers", "iam:ListRoles", "iam:ListGroups",
    "iam:ListAttachedUserPolicies", "iam:ListAttachedRolePolicies",
    "iam:ListAttachedGroupPolicies",
    "iam:ListUserPolicies", "iam:ListRolePolicies", "iam:ListGroupPolicies",
    "iam:GetUserPolicy", "iam:GetRolePolicy", "iam:GetGroupPolicy",
    "iam:ListGroupsForUser",
    "iam:GetPolicy", "iam:GetPolicyVersion",
    "iam:ListAccessKeys",
)


def _document(value):
    """An IAM policy document as a dictionary, however the client returned it.

    botocore decodes IAM policy documents for most operations, so the value
    arrives as a dictionary. It is returned URL encoded in some responses, so
    a string is decoded here rather than assumed to be one shape or the other.
    """
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        return json.loads(urllib.parse.unquote(value))
    raise TypeError(f"a policy document cannot be a {type(value).__name__}")


class AwsCollector:
    """Walks an account and records both what it read and what it could not."""

    def __init__(self, session, regions=(), object_stats=False):
        self.session = session
        self.iam = session.client("iam")
        self.regions = list(regions)
        self.object_stats = object_stats

    # ---------------------------------------------------------------- helpers

    def _try(self, snap, what, scope, call):
        """Run one read, or record why it did not happen.

        Returns (value, ok). A flag rather than a sentinel that could be
        mistaken for data.
        """
        from botocore.exceptions import ClientError, BotoCoreError
        try:
            return call(), True
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            reason = S.DENIED if "AccessDenied" in code or code == "UnauthorizedOperation" else S.FAILED
            snap.gap(what, scope, reason,
                     f"{code}: {e.response.get('Error', {}).get('Message', '')}")
            return None, False
        except BotoCoreError as e:
            snap.gap(what, scope, S.FAILED, str(e))
            return None, False
        except Exception as e:  # noqa: BLE001
            # An older client without a newer operation, a malformed document,
            # an unexpected response shape: each would otherwise end the run
            # and return a traceback instead of a partial snapshot.
            snap.gap(what, scope, S.FAILED, f"{type(e).__name__}: {e}")
            return None, False

    def _try_optional(self, snap, what, scope, call, absent_codes):
        """A read whose subject may legitimately not exist.

        No policy attached settles the reach question; a policy that could not
        be read leaves it open. Providers report both as error codes, so the
        caller names the codes meaning absence.

        Returns (value, settled): settled is True when the read worked and when
        the subject does not exist.
        """
        from botocore.exceptions import ClientError
        try:
            return call(), True
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in absent_codes:
                return None, True
            reason = S.DENIED if "AccessDenied" in code else S.FAILED
            snap.gap(what, scope, reason,
                     f"{code}: {e.response.get('Error', {}).get('Message', '')}")
            return None, False
        except Exception as e:  # noqa: BLE001 - recorded, as in _try
            snap.gap(what, scope, S.FAILED, f"{type(e).__name__}: {e}")
            return None, False

    def _pages_of(self, snap, what, scope, client, operation, **kwargs):
        """Every page of a paginated read on any client.

        A partial listing is marked truncated: a short list of stores reads as
        a small account, and a small account reads as a small breach.
        """
        out = []
        try:
            for page in client.get_paginator(operation).paginate(**kwargs):
                out.append(page)
        except Exception as e:  # noqa: BLE001 - the reason is recorded
            reason = S.TRUNCATED if out else S.DENIED
            snap.gap(what, scope, reason, str(e))
        return out

    def _pages(self, snap, what, scope, operation, **kwargs):
        """Every page of a paginated read, stopping at the first failure.

        A partial listing is recorded as truncated rather than returned as if
        it were the whole set, because a short list of identities reads as a
        small account.
        """
        # Building the paginator is inside the guard as well. A refusal
        # usually arrives while iterating, because paginate is lazy, but
        # parameter validation and a refused first page can both raise there,
        # and either one would otherwise end the whole collection.
        return self._pages_of(snap, what, scope, self.iam, operation, **kwargs)

    # ------------------------------------------------------------- collection

    def collect(self) -> S.Snapshot:
        snap = S.Snapshot(provider="aws", account="", collected_at=S.now(),
                          regions=self.regions)
        who, ok = self._try(snap, "caller identity", "account",
                            self.session.client("sts").get_caller_identity)
        snap.account = who.get("Account", "") if ok else ""
        if not ok:
            # Without the account number the snapshot cannot say which account
            # it describes, which matters once an operator keeps more than one.
            snap.gap("account number", "account", S.DENIED,
                     "sts:GetCallerIdentity was refused")

        groups = self._collect_groups(snap)
        self._collect_users(snap, groups)
        self._collect_roles(snap)
        self._collect_policy_documents(snap)

        # Stores first: the evidence collector reads settings per store.
        from pathtriage.collect.resources import ResourceCollector
        from pathtriage.collect.records import RecordCollector
        ResourceCollector(self.session, self).collect(snap)
        RecordCollector(self.session, self).collect(snap)

        from pathtriage.collect.ladder import LadderCollector
        buckets = ([r.get("name") for r in (snap.resources or {}).values()
                    if r.get("type") == "AWS::S3::Bucket" and r.get("name")]
                   if self.object_stats else [])
        LadderCollector(self.session, self).collect(snap, buckets)

        # Both halves are here; the answer is not. A reader seeing reach and
        # coverage side by side would take the absence of findings for a
        # finding of nothing.
        snap.gap("scoping verdict", "account", S.NOT_COLLECTED,
                 "the snapshot holds reach and evidence settings, but no "
                 "(identity, store) pair carries a verdict yet")
        return snap

    def _collect_groups(self, snap) -> dict:
        out = {}
        for page in self._pages(snap, "group list", "account", "list_groups"):
            for g in page.get("Groups", []):
                name = g["GroupName"]
                attached, _ = self._try(
                    snap, "group attached policies", name,
                    lambda n=name: [p["PolicyArn"] for p in
                                    self.iam.list_attached_group_policies(GroupName=n)["AttachedPolicies"]])
                out[name] = {"arn": g["Arn"], "attached": attached or [],
                             "inline": self._inline(snap, "group", name)}
        return out

    def _inline(self, snap, kind, name) -> dict:
        """Inline policy documents for one identity, by policy name."""
        lister = {"user": ("list_user_policies", "UserName", "get_user_policy"),
                  "role": ("list_role_policies", "RoleName", "get_role_policy"),
                  "group": ("list_group_policies", "GroupName", "get_group_policy")}[kind]
        op, key, getter = lister
        names, ok = self._try(snap, f"{kind} inline policy names", name,
                              lambda: getattr(self.iam, op)(**{key: name})["PolicyNames"])
        if not ok:
            return {}
        out = {}
        for policy_name in names:
            doc, got = self._try(
                snap, f"{kind} inline policy document", f"{name}/{policy_name}",
                lambda p=policy_name: getattr(self.iam, getter)(
                    **{key: name, "PolicyName": p})["PolicyDocument"])
            if got:
                out[policy_name] = _document(doc)
        return out

    def _attached(self, snap, kind, name) -> list:
        op = {"user": ("list_attached_user_policies", "UserName"),
              "role": ("list_attached_role_policies", "RoleName")}[kind]
        got, ok = self._try(
            snap, f"{kind} attached policies", name,
            lambda: [p["PolicyArn"] for p in
                     getattr(self.iam, op[0])(**{op[1]: name})["AttachedPolicies"]])
        return got if ok else []

    def _collect_users(self, snap, groups) -> None:
        for page in self._pages(snap, "user list", "account", "list_users"):
            for u in page.get("Users", []):
                name = u["UserName"]
                member_of, ok = self._try(
                    snap, "group membership", name,
                    lambda: [g["GroupName"] for g in
                             self.iam.list_groups_for_user(UserName=name)["Groups"]])
                attached = self._attached(snap, "user", name)
                inline = self._inline(snap, "user", name)
                for group_name in (member_of or []):
                    held = groups.get(group_name)
                    if held is None:
                        snap.gap("group policies", f"{name} via {group_name}",
                                 S.DENIED, "the group was not in the group list")
                        continue
                    attached = attached + held["attached"]
                    for pn, doc in held["inline"].items():
                        inline[f"{group_name}/{pn}"] = doc
                keys, _ = self._try(
                    snap, "access keys", name,
                    lambda: [{"id": k["AccessKeyId"], "status": k["Status"],
                              "created": str(k.get("CreateDate", ""))}
                             for k in self.iam.list_access_keys(
                                 UserName=name)["AccessKeyMetadata"]])
                snap.identities[u["Arn"]] = {
                    "name": name, "kind": "user", "path": u.get("Path", "/"),
                    "access_keys": keys or [],
                    "trust_policy": None, "attached": sorted(set(attached)),
                    "inline": inline, "groups": member_of or [],
                    "boundary_arn": (u.get("PermissionsBoundary") or {}).get(
                        "PermissionsBoundaryArn"),
                    "service_linked": False,
                }

    def _collect_roles(self, snap) -> None:
        for page in self._pages(snap, "role list", "account", "list_roles"):
            for r in page.get("Roles", []):
                name = r["RoleName"]
                trust = r.get("AssumeRolePolicyDocument")
                snap.identities[r["Arn"]] = {
                    "name": name, "kind": "role", "path": r.get("Path", "/"),
                    "max_session_duration": r.get("MaxSessionDuration"),
                    "trust_policy": _document(trust) if trust else None,
                    "attached": self._attached(snap, "role", name),
                    "inline": self._inline(snap, "role", name),
                    "groups": [],
                    "boundary_arn": (r.get("PermissionsBoundary") or {}).get(
                        "PermissionsBoundaryArn"),
                    "service_linked": r.get("Path", "/").startswith("/aws-service-role/"),
                }
                if trust is None:
                    snap.gap("role trust policy", name, S.DENIED,
                             "list_roles returned the role without its trust policy")

    def _collect_policy_documents(self, snap) -> None:
        """The document behind every managed policy ARN any identity attaches.

        AWS-managed included: a grant arriving through AdministratorAccess
        counts as much as one written in the account.
        """
        wanted = set()
        for ident in snap.identities.values():
            wanted.update(ident["attached"])
            if ident.get("boundary_arn"):
                wanted.add(ident["boundary_arn"])
        for arn in sorted(wanted):
            meta, ok = self._try(snap, "managed policy", arn,
                                 lambda a=arn: self.iam.get_policy(PolicyArn=a)["Policy"])
            if not ok:
                continue
            version, ok = self._try(
                snap, "managed policy document", arn,
                lambda a=arn, v=meta["DefaultVersionId"]:
                    self.iam.get_policy_version(PolicyArn=a, VersionId=v)["PolicyVersion"])
            if not ok:
                continue
            snap.policies[arn] = {
                "name": meta.get("PolicyName", arn.rsplit("/", 1)[-1]),
                "document": _document(version["Document"]),
                "scope": "aws" if ":aws:policy/" in arn else "local",
            }


def gather(profile=None, region=None, regions=(),
           object_stats=False) -> S.Snapshot:
    """Collect a snapshot from whichever account the credentials point at."""
    import boto3
    session = boto3.Session(profile_name=profile, region_name=region)
    return AwsCollector(session,
                        regions=regions or ([region] if region else []),
                        object_stats=object_stats).collect()
