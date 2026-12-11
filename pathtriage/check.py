"""One store, one answer, the smallest set of permissions that can give it.

`gather` walks an account and declares 32 permissions. A first run that needs
32 permissions dies in an approval queue, so `check` takes one store ARN and
calls only what that store needs. The point is a run somebody can do on a
Tuesday afternoon without asking anyone.

The answer is whether access to the store could be established after a breach,
and whether it could be ruled out. Ruling out is what shrinks a notification,
and it needs four things at once: the store is covered by a selector, reads are
included, the trail was logging, and the window is still retained.
"""
from __future__ import annotations

import re

# A bare argument is taken as a bucket name only when it could be one. Without
# the check, `check "not a store"` becomes an API call that fails for a reason
# the operator cannot read.
BUCKET_NAME = re.compile(r"[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]")

from pathtriage import snapshot as S
from pathtriage.evidence import (  # noqa: F401 - kept importable from check
    ladder, resolution, selector_covers,
    OBJECT_KEY, REQUEST, VOLUME, NO_EVIDENCE,
)

# What `check` needs for one S3 bucket, as against 32 for a whole account.
NEEDED_S3 = (
    "sts:GetCallerIdentity",
    "s3:GetBucketLocation", "s3:GetBucketPolicy", "s3:GetBucketLogging",
    "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
    "cloudtrail:GetEventSelectors",
)

# Verdicts, in the order a reader cares about them.
NONE = "none"            # nothing recorded: access can be neither shown nor ruled out
PARTIAL = "partial"      # recorded that something happened, not which records
FULL = "full"            # recorded, down to the record
EXPIRED = "expired"      # it was recorded, and the evidence is gone
UNKNOWN = "unknown"      # a read did not happen, so the verdict is not settled


def parse_target(target: str) -> tuple:
    """A store reference as (service, arn, name).

    Accepts the forms somebody actually types: an ARN, or an s3:// URL, or a
    bare bucket name.
    """
    t = target.strip().rstrip("/")
    if t.startswith("arn:"):
        parts = t.split(":", 5)
        service = parts[2]
        name = parts[5].split("/")[-1] if len(parts) > 5 else ""
        return service, t, name
    if t.startswith("s3://"):
        name = t[len("s3://"):].split("/")[0]
        return "s3", f"arn:aws:s3:::{name}", name
    if BUCKET_NAME.fullmatch(t):
        return "s3", f"arn:aws:s3:::{t}", t
    raise ValueError(
        f"{target!r} is not a store reference this version reads. Use an ARN, "
        "an s3:// URL, or a bucket name.")


def verdict_for(snap: S.Snapshot, arn: str, service: str, window=None,
                retention_days=None, now=None,
                allow_unverified=False) -> dict:
    """The scoping verdict for one store: resolution, and what it settles."""
    res = resolution(snap, arn, service, window, retention_days, now,
                     allow_unverified)
    verdict = {OBJECT_KEY: FULL, REQUEST: PARTIAL,
               VOLUME: PARTIAL, NO_EVIDENCE: NONE}[res["resolution"]]
    if res["resolution"] == OBJECT_KEY:
        why = res["why"]
        if res["blocks"]:
            # The source still names what it recorded, so access can be
            # shown; what it cannot do is rule access out over the window.
            verdict = PARTIAL
            why = f"{why}, but {res['blocks'][0]}"
    elif res["resolution"] == NO_EVIDENCE:
        # The object-key rung's reason is the useful one: it says what stopped
        # the best source rather than that nothing was left.
        top = next(r for r in res["rungs"] if r["rung"] == OBJECT_KEY)
        verdict = UNKNOWN if "not settled" in top["why"] else NONE
        why = top["why"]
    else:
        why = f"{res['why']}, but no source names which objects"
    return {"verdict": verdict, "why": why,
            "can_rule_out": res["can_exclude"],
            "can_name_objects": res["can_name_objects"],
            "resolution": res["resolution"],
            "source": res["source"], "limits": res["limits"],
            "blocks": res["blocks"], "rungs": res["rungs"]}
