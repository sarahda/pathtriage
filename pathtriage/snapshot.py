"""The file `gather` writes and `analyze` reads.

Split in two so the half needing credentials and the half doing the thinking
never run in the same place. The snapshot records what it failed to collect,
because an unread permission and an absent risk must not look alike: a
collector that drops a denied call reports a clean account.
"""
from __future__ import annotations

import datetime
import json
from dataclasses import dataclass, field, asdict

SCHEMA = "pathtriage.snapshot/1"

# Why a part of the account is not in the snapshot. The analysis treats each
# reason the same way, as an absence of knowledge rather than an absence of
# risk, but an operator fixing coverage needs them apart: DENIED is a
# permission to grant the gathering identity, NOT_COLLECTED is a part of the
# account this version does not read yet, and FAILED is a call that broke for
# some other reason and may work on a re-run.
DENIED = "denied"
NOT_COLLECTED = "not_collected"
FAILED = "failed"
TRUNCATED = "truncated"


@dataclass
class Gap:
    """One thing the snapshot does not contain, and why.

    what: kind of data. scope: what it was wanted for. detail: the provider's
    own message, not a paraphrase.
    """

    what: str
    scope: str
    reason: str
    detail: str = ""


@dataclass
class Snapshot:
    """One account, as it was readable at one moment.

    Plain dictionaries, not typed objects: a snapshot is a wire format a later
    version must keep loading, so the schema version defines its shape.

    identities: arn -> {name, kind, path, trust_policy, attached, inline,
                groups, boundary_arn, service_linked}
    policies:   arn -> {name, document, scope}, AWS-managed included
    resources:  arn -> {type, name, region, resource_policy, ...}
    records:    trails, selectors, logging status, retention, object-level
                detail. Empty means the layer did not run, and a gap says so.
    """

    provider: str
    account: str
    collected_at: str
    schema: str = SCHEMA
    regions: list[str] = field(default_factory=list)
    identities: dict = field(default_factory=dict)
    policies: dict = field(default_factory=dict)
    resources: dict = field(default_factory=dict)
    records: dict = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)

    def gap(self, what: str, scope: str, reason: str, detail: str = "") -> None:
        self.gaps.append(Gap(what=what, scope=scope, reason=reason, detail=detail))

    def gaps_for(self, reason: str) -> list[Gap]:
        return [g for g in self.gaps if g.reason == reason]

    def is_empty(self) -> bool:
        return not self.identities


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write(snap: Snapshot, path: str) -> None:
    with open(path, "w") as fh:
        json.dump(asdict(snap), fh, indent=1, sort_keys=True)
        fh.write("\n")


class Unreadable(Exception):
    """The file is not a snapshot this version can analyse."""


def read(path: str) -> Snapshot:
    """Load a snapshot, refusing a file whose schema does not match.

    A later version's snapshot may hold identities under keys this one does not
    know, and analysing it would silently leave them out.
    """
    try:
        with open(path) as fh:
            raw = json.load(fh)
    except json.JSONDecodeError as e:
        raise Unreadable(f"{path}: not JSON ({e})") from e
    if not isinstance(raw, dict):
        raise Unreadable(f"{path}: a snapshot is a JSON object")
    found = raw.get("schema")
    if found != SCHEMA:
        raise Unreadable(
            f"{path}: schema is {found!r}, this version reads {SCHEMA!r}. "
            "Gather the snapshot again with a matching version of PathTriage."
        )
    missing = [k for k in ("provider", "account", "collected_at") if k not in raw]
    if missing:
        raise Unreadable(f"{path}: snapshot is missing {', '.join(missing)}")
    gaps = [Gap(**g) for g in raw.get("gaps", [])]
    return Snapshot(
        provider=raw["provider"],
        account=raw["account"],
        collected_at=raw["collected_at"],
        schema=raw["schema"],
        regions=raw.get("regions", []),
        identities=raw.get("identities", {}),
        policies=raw.get("policies", {}),
        resources=raw.get("resources", {}),
        records=raw.get("records", {}),
        gaps=gaps,
    )
