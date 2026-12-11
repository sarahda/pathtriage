"""How long a credential outlives the record of its use.

Two settings that look fine on their own. A credential that stays valid for
ninety days, and a log kept for seven. Nobody compares them because the token
policy belongs to the identity team and the retention belongs to security
operations, so the product of the two is never computed.

    credential life   90 days
    log retention      7 days
    blind window      83 days

Inside the blind window, activity by that credential can be neither shown nor
excluded. The record was never kept, so no later investigation recovers it.

Retention is read rather than assumed from a licence tier, and each number
carries where it came from. A platform floor that cannot be configured is a
constant here, marked as such, because reporting it as measured would be
wrong.
"""
from __future__ import annotations

from pathtriage import record as R
from pathtriage.record import MEASURED, PLATFORM, UNKNOWN  # noqa: F401

# Not knowing how long a credential lasts is not the same as it lasting
# forever, so UNKNOWN and UNBOUNDED stay apart: reporting the first as the
# second inflates findings.
UNBOUNDED = "unbounded"

# CloudTrail keeps management events for ninety days at no charge and the
# figure is not configurable, so it is the floor when no trail retains more.
# It carries management events only, which is why retention is asked for by
# kind: ninety days of management events answers nothing about what data was
# read, and treating it as the answer is the safe-looking error this tool
# exists to prevent.
AWS_EVENT_HISTORY_DAYS = 90

MANAGEMENT = "management"
DATA = "data"

# An IAM access key has no expiry. It is valid until somebody deletes it, so a
# window opened by a stolen key has no upper bound.
ACCESS_KEY_LIFE_DAYS = None

HOURS = 3600.0


def _days(seconds):
    return None if seconds is None else seconds / 86400.0


def credential_life(identity):
    """How long one identity's credentials stay usable, and what bounds it.

    Returns {days, basis, what}. days of None means unbounded.
    """
    if identity.get("kind") == "user" and identity.get("access_keys"):
        active = [k for k in identity["access_keys"]
                  if k.get("status") == "Active"]
        if active:
            return {"days": ACCESS_KEY_LIFE_DAYS, "basis": PLATFORM,
                    "what": f"{len(active)} active access key(s), which do not "
                            "expire"}
    seconds = identity.get("max_session_duration")
    if seconds:
        return {"days": _days(seconds), "basis": MEASURED,
                "what": f"role max session duration {seconds / HOURS:.0f}h"}
    if identity.get("kind") == "role":
        return {"days": _days(3600), "basis": PLATFORM,
                "what": "role session, default 1h"}
    return {"days": None, "basis": UNKNOWN,
            "what": "no credential lifetime could be read for this identity"}


def _carries_data(selectors):
    if not selectors:
        return False
    for sel in selectors.get("advanced") or []:
        for field in sel.get("FieldSelectors", []):
            if field.get("Field") == "eventCategory" and \
                    "Data" in (field.get("Equals") or []):
                return True
    for sel in selectors.get("basic") or []:
        if sel.get("DataResources"):
            return True
    return False


def evidence_retention(snap, kind=DATA):
    """The longest retention any source of that kind gives.

    Asked for by kind because the ninety day event history carries management
    events only. Using it to answer a question about data access would report
    ninety days of evidence for something it records nothing about.

    The longest rather than the shortest: a claim needs one source that still
    holds the window. Every source considered is returned, including the ones
    of the other kind, so a report can show what was and was not counted.
    """
    records = snap.records or {}
    options = []
    data_buckets = {t.get("log_bucket") for t in records.get("trails") or []
                    if _carries_data(t.get("selectors"))}
    for eds in records.get("event_data_stores") or []:
        days = eds.get("retention_days")
        if days:
            options.append({
                "days": float(days), "basis": MEASURED,
                "kind": DATA if _carries_data(
                    {"advanced": eds.get("advanced_selectors")}) else MANAGEMENT,
                "what": f"event data store {eds.get('name', '')}"})
    for bucket, rules in (records.get("log_bucket_lifecycle") or {}).items():
        bucket_kind = DATA if bucket in data_buckets else MANAGEMENT
        if rules is None:
            options.append({"days": None, "basis": UNKNOWN, "kind": bucket_kind,
                            "what": f"lifecycle of {bucket} could not be read"})
            continue
        expiries = [r.get("expiration_days") for r in rules
                    if r.get("status") == "Enabled" and r.get("expiration_days")]
        if expiries:
            options.append({"days": float(min(expiries)), "basis": MEASURED,
                            "kind": bucket_kind,
                            "what": f"log bucket {bucket} expires objects"})
        elif records.get("trails"):
            options.append({"days": None, "basis": MEASURED,
                            "kind": bucket_kind,
                            "what": f"log bucket {bucket} expires nothing"})
    options.append({"days": float(AWS_EVENT_HISTORY_DAYS), "basis": PLATFORM,
                    "kind": MANAGEMENT,
                    "what": "cloudtrail event history, management events only"})

    matching = [o for o in options if o["kind"] == kind]
    if not matching:
        return {"days": 0.0, "basis": MEASURED, "kind": kind,
                "what": f"no source of {kind} events was found",
                "considered": options}
    options, all_options = matching, options

    unbounded = [o for o in options if o["days"] is None
                 and o["basis"] != UNKNOWN]
    if unbounded:
        best = unbounded[0]
    else:
        bounded = [o for o in options if o["days"] is not None]
        best = max(bounded, key=lambda o: o["days"]) if bounded else options[-1]
    return {"days": best["days"], "basis": best["basis"], "kind": kind,
            "what": best["what"], "considered": all_options,
            "claim": _claim_for(best).as_dict()}


def blind_window(identity, retention, lag=None):
    """The span a credential could have been used over with nothing kept.

    Returns {days, bounded, why}. days of None with bounded False means the
    span has no upper bound, which is the case for a credential that never
    expires. The lag shortens what the record still covers, because evidence
    ages out while nobody is looking.
    """
    life = credential_life(identity)
    if not isinstance(lag, dict):
        lag = detection_lag(lag)
    effective = effective_retention(retention, lag)
    kept = effective["days"]
    base = {"credential": life, "retention": retention, "lag": lag,
            "effective_retention": effective}

    if life["basis"] == UNKNOWN:
        return {**base, "days": None, "bounded": None,
                "why": f"{life['what']}, so the window cannot be computed"}
    if life["days"] is None:
        return {**base, "days": None, "bounded": False,
                "why": f"{life['what']}, so the window has no upper bound; "
                       f"{_describe(kept)} evidence is left once "
                       f"{lag['what']} is spent"
                       if lag["days"] else
                       f"{life['what']}, so the window has no upper bound; "
                       f"{_describe(kept)} evidence is kept"}
    if kept is None:
        return {**base, "days": 0.0, "bounded": True,
                "why": f"evidence is kept for as long as {life['what']} lasts"}
    # A lag that outruns retention closes the window over the compromise
    # itself, so the whole credential life is blind however short it is.
    if effective["covers_the_compromise"] is False:
        return {**base, "days": life["days"], "bounded": True,
                "why": f"{lag['what']} outruns "
                       f"{_describe(retention['days'])} of evidence, so "
                       f"nothing is kept by the time anyone looks and the "
                       f"whole {life['what']} is blind"}
    gap = life["days"] - kept
    if gap <= 0:
        return {**base, "days": 0.0, "bounded": True,
                "why": f"{_describe(kept)} evidence covers {life['what']}"}
    return {**base, "days": gap, "bounded": True,
            "why": f"{life['what']} outlives {_describe(kept)} evidence by "
                   f"{_describe(gap)}"}


def _claim_for(option):
    if option["basis"] == PLATFORM:
        return R.platform(option["days"], option["what"])
    if option["basis"] == UNKNOWN:
        return R.unknown(option["what"])
    return R.measured(option["days"], option["what"],
                      "cloudtrail:DescribeTrails",
                      "s3:GetBucketLifecycleConfiguration")


def _describe(days):
    """Days, or hours below a day, so a twelve hour span is not printed as 0."""
    if days is None:
        return "an unbounded span"
    if days == 0:
        return "no"
    if days < 1:
        return f"{days * 24:.0f} hours"
    return f"{days:.0f} days"


def worst(snap, lag=None):
    """The identity whose credentials outlive the evidence by the most."""
    retention = evidence_retention(snap)
    lag = detection_lag(lag)
    rows = []
    for arn, identity in (snap.identities or {}).items():
        window = blind_window(identity, retention, lag)
        rows.append({"arn": arn, "name": identity.get("name", ""),
                     "kind": identity.get("kind", ""), **window})
    # Unbounded first, then the largest gap, then the ones that could not be
    # computed, which are a coverage problem rather than a finding.
    rows.sort(key=lambda r: (r["bounded"] is None,
                             r["bounded"] is not False,
                             -(r["days"] or 0)))
    return rows


# Detection lag cannot be read from an account, so it is never assumed. The
# operator gives their own figure, or names a published one, and the report
# says which.
LAG_REFERENCE = {
    "global": (14, "Mandiant M-Trends 2026, global median dwell time across "
                   "2025 investigations"),
    "internal": (9, "Mandiant M-Trends 2026, median dwell time for incidents "
                    "discovered internally in 2025"),
    "external": (25, "Mandiant M-Trends 2026, median dwell time for incidents "
                     "learned of by external notification in 2025"),
}


def detection_lag(value=None):
    """Days between the compromise and the moment anyone starts looking."""
    if value is None:
        return {"days": None, "basis": UNKNOWN,
                "what": "detection lag was not given",
                "claim": R.unknown("not given").as_dict()}
    if isinstance(value, str) and value in LAG_REFERENCE:
        days, citation = LAG_REFERENCE[value]
        return {"days": float(days), "basis": R.REFERENCE,
                "what": f"the {value} median detection lag of "
                        f"{days} days",
                "claim": R.reference(float(days), citation).as_dict()}
    days = float(value)
    if days < 0:
        raise ValueError("a detection lag cannot be negative")
    return {"days": days, "basis": R.CLIENT_SUPPLIED,
            "what": f"a detection lag of {_describe(days)}",
            "claim": R.client_supplied(days, "given by the operator").as_dict()}


def effective_retention(retention, lag):
    """What the record still covers once the lag is spent.

    Evidence ages out while nobody is looking. A seven day log and a
    fourteen day lag leave nothing: by the time the investigation opens, the
    window has already closed over the compromise itself.
    """
    kept, spent = retention["days"], lag["days"]
    if kept is None or spent is None:
        return {"days": kept, "covers_the_compromise": None if spent is None
                else True, "lag": lag, "retention": retention}
    left = kept - spent
    return {"days": max(0.0, left), "covers_the_compromise": left > 0,
            "lag": lag, "retention": retention}
