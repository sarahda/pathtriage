"""What evidence exists for access to one store, and at what resolution.

Four rungs. The tool reports the highest available one instead of failing,
because every account has a bill even when nothing else was turned on.

  object-key     names which objects    data events, S3 server access logging
  request-level  names requests         CloudFront or ALB access logs
  volume         bounds bytes out       cost and usage, VPC flow logs
  none           nothing

Volume cannot say which objects were read. It can say that fewer bytes left
than an object's size, which excludes that object, and exclusion is what
shrinks a notification set.
"""
from __future__ import annotations

import fnmatch

OBJECT_KEY = "object-key"
REQUEST = "request-level"
VOLUME = "volume"
NO_EVIDENCE = "none"

ORDER = (OBJECT_KEY, REQUEST, VOLUME, NO_EVIDENCE)


def _type_matches(declared, service):
    return service.split("-")[0].lower() in str(declared).lower()


def _arn_prefix(value, arn):
    v, a = str(value).rstrip("/"), str(arn).rstrip("/")
    return a == v or a.startswith(v + "/") or v.startswith(a + "/") \
        or fnmatch.fnmatch(a, v)


def _arn_matches(field, arn):
    for op in ("Equals", "StartsWith", "NotEquals", "NotStartsWith"):
        values = field.get(op) or []
        if not values:
            continue
        hit = any(_arn_prefix(v, arn) for v in values)
        if op.startswith("Not"):
            if hit:
                return False
        elif hit:
            return True
    return not any(field.get(op) for op in ("Equals", "StartsWith"))


def selector_covers(selectors, arn, service):
    """Whether a trail's selectors record data events for one store.

    reads is False for a write-only selector, which says nothing about a read.
    """
    for sel in (selectors.get("advanced") or []):
        fields = {f.get("Field"): f for f in sel.get("FieldSelectors", [])}
        if "Data" not in ((fields.get("eventCategory", {}).get("Equals")) or []):
            continue
        types = (fields.get("resources.type", {}).get("Equals")) or []
        if types and not any(_type_matches(t, service) for t in types):
            continue
        res_arn = fields.get("resources.ARN")
        if res_arn is not None and not _arn_matches(res_arn, arn):
            continue
        equals = (fields.get("readOnly", {}).get("Equals")) or []
        reads = (not equals) or ("true" in [str(v).lower() for v in equals])
        return {"covered": True, "reads": reads,
                "why": sel.get("Name") or "advanced selector"}

    for sel in (selectors.get("basic") or []):
        rw = str(sel.get("ReadWriteType", "All"))
        for res in sel.get("DataResources", []):
            if not _type_matches(res.get("Type", ""), service):
                continue
            values = res.get("Values") or []
            if values and not any(_arn_prefix(v, arn) for v in values):
                continue
            return {"covered": True, "reads": rw in ("All", "ReadOnly"),
                    "why": f"basic selector, ReadWriteType {rw}"}
    return {"covered": False, "reads": False, "why": "no selector names it"}


def _rung(name, available, source="", why="", limits=()):
    return {"rung": name, "available": available, "source": source,
            "why": why, "limits": list(limits)}


def _data_events(snap, arn, service):
    trails = (snap.records or {}).get("trails") or []
    blind = [t for t in trails if t["selectors"]["basic"] is None
             and t["selectors"]["advanced"] is None]
    reading, writes_only = [], []
    for t in trails:
        cover = selector_covers(t["selectors"], arn, service)
        if not cover["covered"]:
            continue
        (reading if cover["reads"] else writes_only).append((t, cover))
    if not reading:
        if blind:
            why = (f"{len(blind)} trail(s) would not reveal their selectors, "
                   "so coverage is not settled")
        elif writes_only:
            why = ("the only selector covering this store logs writes only, "
                   "which proves nothing about a read")
        else:
            why = "no trail records read data events for this store"
        return _rung(OBJECT_KEY, False, "cloudtrail data events", why)
    live = [t for t, _ in reading if t.get("logging") is not False]
    if not live:
        return _rung(OBJECT_KEY, False, "cloudtrail data events",
                     "every trail covering this store has logging stopped")
    trail, cover = reading[0]
    limits = []
    if trail.get("log_file_validation") is False:
        limits.append("log file validation is off, so the log cannot be shown "
                      "to be unedited")
    if trail.get("latest_stop_logging_time"):
        limits.append(f"logging last stopped at "
                      f"{trail['latest_stop_logging_time']}")
    return _rung(OBJECT_KEY, True, f"cloudtrail data events, trail "
                 f"{trail.get('name', '')}", cover["why"], limits)


def _server_access_log(snap, arn, service):
    if service != "s3":
        return _rung(OBJECT_KEY, False, "s3 server access logging",
                     "not an S3 store")
    name = str(arn).rsplit(":", 1)[-1]
    entry = ((snap.records or {}).get("s3_access_logging") or {}).get(name)
    if entry is None:
        return _rung(OBJECT_KEY, False, "s3 server access logging",
                     "the setting was not read")
    if not entry.get("enabled"):
        return _rung(OBJECT_KEY, False, "s3 server access logging", "off")
    return _rung(OBJECT_KEY, True, "s3 server access logging",
                 f"delivering to {entry.get('target_bucket')}",
                 ["best effort delivery, so a request may be missing"])


def _distribution_logs(snap, arn, service):
    name = str(arn).rsplit(":", 1)[-1]
    for d in ((snap.records or {}).get("cloudfront") or []):
        if name not in (d.get("origins") or []):
            continue
        if (d.get("logging") or {}).get("enabled"):
            return _rung(REQUEST, True,
                         f"cloudfront access logs, distribution {d.get('id')}",
                         "the store is an origin of a logged distribution",
                         ["requests served from cache may not reach the store",
                          "covers only access through the distribution"])
        return _rung(REQUEST, False,
                     f"cloudfront access logs, distribution {d.get('id')}",
                     "the distribution has access logging off")
    return _rung(REQUEST, False, "cloudfront access logs",
                 "no logged distribution serves this store")


def _volume(snap, arn, service):
    records = snap.records or {}
    cur = records.get("cost_and_usage") or []
    flows = records.get("flow_logs") or []
    active = [f for f in flows if f.get("enabled")]
    if cur:
        report = cur[0]
        limits = ["daily granularity, so a window of hours widens to a day",
                  "external egress only, so a copy inside the account is "
                  "invisible",
                  "not attributable to an identity"]
        if not report.get("resources_included"):
            limits.append("resource level data is off, so bytes cannot be "
                          "split per store")
        return _rung(VOLUME, True, f"cost and usage report "
                     f"{report.get('name', '')}",
                     "egress bytes bound what could have left", limits)
    if active:
        return _rung(VOLUME, True,
                     f"vpc flow logs on {active[0].get('resource_id', '')}",
                     "transferred bytes bound what could have left",
                     ["no object keys", "covers traffic through the VPC only",
                      "not attributable to an identity"])
    return _rung(VOLUME, False, "cost and usage, vpc flow logs",
                 "neither is available in this snapshot")


def ladder(snap, arn, service):
    """Every rung, in resolution order, with why each is or is not available."""
    key_rungs = [_data_events(snap, arn, service),
                 _server_access_log(snap, arn, service)]
    out = []
    best_key = next((r for r in key_rungs if r["available"]), None)
    out.append(best_key or key_rungs[0])
    if best_key:
        out.extend(r for r in key_rungs if r is not best_key and r["available"])
    out.append(_distribution_logs(snap, arn, service))
    out.append(_volume(snap, arn, service))
    return out


def resolution(snap, arn, service):
    """The highest available rung, and what it can and cannot settle."""
    rungs = ladder(snap, arn, service)
    for name in ORDER[:-1]:
        hit = next((r for r in rungs if r["rung"] == name and r["available"]),
                   None)
        if hit:
            return {"resolution": name,
                    "can_name_objects": name == OBJECT_KEY,
                    "can_exclude": True,
                    "source": hit["source"],
                    "why": hit["why"],
                    "limits": hit["limits"],
                    "rungs": rungs}
    return {"resolution": NO_EVIDENCE, "can_name_objects": False,
            "can_exclude": False, "source": "",
            "why": "no evidence source covers this store",
            "limits": [], "rungs": rungs}


def excluded_by_size(egress_bytes, object_stats):
    """How many objects could not have left, given the bytes that did.

    Returns None when the object listing is not complete: a sample's smallest
    object is an upper bound on the true smallest, so excluding from a sample
    could exclude an object that did leave.
    """
    if egress_bytes is None or not object_stats:
        return None
    if object_stats.get("source") != "complete":
        return None
    smallest = object_stats.get("smallest_bytes")
    count = object_stats.get("count")
    if smallest is None or count is None:
        return None
    if egress_bytes < smallest:
        return count
    return None
