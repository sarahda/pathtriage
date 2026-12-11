"""Where a claim came from, and an identifier that survives a re-run.

A figure the client supplied must not be presentable as one the tool
measured, and the same finding has to keep its identifier across runs so two
engagements can be compared.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict

MEASURED = "measured"               # read from the provider
DERIVED = "derived"                 # computed from measured values
CLIENT_SUPPLIED = "client-supplied"  # given by the operator, not verified
PLATFORM = "platform-default"       # a documented default that cannot be read
REFERENCE = "reference"             # a published figure from outside this account
UNKNOWN = "unknown"                 # could not be established

BASES = (MEASURED, DERIVED, CLIENT_SUPPLIED, PLATFORM, REFERENCE, UNKNOWN)

RULESET = "pathtriage.rules/1"


@dataclass
class Claim:
    value: object
    basis: str
    sources: list = field(default_factory=list)
    note: str = ""

    def __post_init__(self):
        if self.basis not in BASES:
            raise ValueError(f"{self.basis!r} is not a basis; use one of {BASES}")
        if self.basis in (MEASURED, DERIVED) and not self.sources:
            raise ValueError(
                f"a {self.basis} claim has to name what it came from")

    def as_dict(self):
        return asdict(self)


def measured(value, *sources, note=""):
    return Claim(value, MEASURED, list(sources), note)


def derived(value, *sources, note=""):
    return Claim(value, DERIVED, list(sources), note)


def client_supplied(value, note=""):
    return Claim(value, CLIENT_SUPPLIED, [], note)


def platform(value, note=""):
    return Claim(value, PLATFORM, [], note)


def reference(value, citation):
    return Claim(value, REFERENCE, [], citation)


def unknown(note=""):
    return Claim(None, UNKNOWN, [], note)


def _canonical(parts):
    return json.dumps([_stable(p) for p in parts], sort_keys=True,
                      separators=(",", ":"), default=str)


def _stable(value):
    # Order-independent, so a reordered policy is the same finding.
    if isinstance(value, (set, frozenset)):
        return sorted(str(v) for v in value)
    if isinstance(value, (list, tuple)):
        return sorted(_stable(v) for v in value) if all(
            isinstance(v, (str, int, float, bool, type(None))) for v in value
        ) else [_stable(v) for v in value]
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in sorted(value.items())}
    return value


def fingerprint(rule, *parts):
    # The account is left out, so the same misconfiguration in two client
    # accounts shares an identifier and a firm can count the pattern.
    digest = hashlib.sha256(
        f"{RULESET}|{rule}|{_canonical(parts)}".encode()).hexdigest()
    return f"{rule}-{digest[:16]}"


def stamp(finding, rule, *parts, **claims):
    finding["rule"] = rule
    finding["fingerprint"] = fingerprint(rule, *parts)
    finding["ruleset"] = RULESET
    for name, claim in claims.items():
        finding[name] = claim.as_dict() if isinstance(claim, Claim) else claim
    return finding


def ruleset_stamp(*modules):
    # Hashes the rule source, because a version string is forgotten when a
    # rule changes and a report that cannot name its rules cannot be compared.
    import inspect
    blob = "".join(sorted(inspect.getsource(m) for m in modules))
    return f"{RULESET}+{hashlib.sha256(blob.encode()).hexdigest()[:12]}"
