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
from datetime import datetime, timedelta, timezone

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


def _rung(name, available, source="", why="", limits=(), blocks=()):
    # limits qualify an exclusion; blocks withdraw it. A log that cannot be
    # shown to have run through the whole window supports no exclusion over
    # that window, however complete it looks right now.
    return {"rung": name, "available": available, "source": source,
            "why": why, "limits": list(limits), "blocks": list(blocks)}


def _moment(value):
    if value is None or isinstance(value, datetime):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _day(moment):
    return moment.strftime("%Y-%m-%d %H:%M")


def window_conditions(trail, window, retention_days=None, now=None):
    """Why an absent event over this window would not settle anything.

    Two of the four conditions are about the whole window rather than the
    present moment: logging has to have run for all of it, and the window has
    to still sit inside retention. A trail that is logging now and a window
    that opened before the record reaches back are each enough to make an
    absent event uninformative.
    """
    start, end = _moment(window[0]), _moment(window[1])
    if start is None or end is None:
        return ["the window was not given, so only the present state of "
                "logging was checked"]
    now = _moment(now) or datetime.now(timezone.utc)
    broken = []

    logging_on = trail.get("logging")
    stopped = _moment(trail.get("latest_stop_logging_time"))
    started = _moment(trail.get("latest_start_logging_time"))
    if logging_on is None:
        broken.append("the trail status could not be read, so whether logging "
                      "ran through the window is not settled")
    elif logging_on is False:
        broken.append("logging is off, so the end of the window is unrecorded")
    else:
        if started and started >= end:
            broken.append(f"logging only began at {_day(started)}, after the "
                          "window closed")
        elif started and started > start:
            broken.append(f"logging began at {_day(started)}, after the "
                          "window opened")
        if stopped and start <= stopped <= end:
            broken.append(f"logging stopped at {_day(stopped)}, inside the "
                          "window")

    if retention_days is not None:
        edge = now - timedelta(days=float(retention_days))
        if start < edge:
            broken.append(f"the record reaches back to {_day(edge)} and the "
                          "window opens before that")
    return broken


def _data_events(snap, arn, service, window=None, retention_days=None,
                 now=None, allow_unverified=False):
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
    limits, blocks = [], []
    if trail.get("log_file_validation") is False:
        # A log nobody can show to be unedited is the one an investigation is
        # challenged on, so this withdraws the exclusion unless the operator
        # accepts it.
        (limits if allow_unverified else blocks).append(
            "log file validation is off, so the log cannot be shown to be "
            "unedited")
    if window is not None:
        blocks.extend(window_conditions(trail, window, retention_days, now))
    elif trail.get("latest_stop_logging_time"):
        limits.append(f"logging last stopped at "
                      f"{trail['latest_stop_logging_time']}; pass a window to "
                      "learn whether that falls inside it")
    return _rung(OBJECT_KEY, True, f"cloudtrail data events, trail "
                 f"{trail.get('name', '')}", cover["why"], limits, blocks)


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
    found = (snap.records or {}).get("cloudfront")
    if found is None:
        return _rung(REQUEST, False, "cloudfront access logs",
                     "the distribution list was not read, so whether one "
                     "serves this store is not settled")
    for d in found:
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
    if not found:
        return _rung(REQUEST, False, "cloudfront access logs",
                     "the account has no distribution")
    return _rung(REQUEST, False, "cloudfront access logs",
                 f"none of the {len(found)} distribution(s) read serves this "
                 "store")


GRAIN = {"HOURLY": "hourly granularity, so a window of minutes widens to "
                   "an hour",
         "DAILY": "daily granularity, so a window of hours widens to a day",
         "MONTHLY": "monthly granularity, so a window of days widens to a "
                    "month"}


def _volume(snap, arn, service):
    records = snap.records or {}
    cur = records.get("cost_and_usage")
    flows = records.get("flow_logs")
    unread = [name for name, value in (("cost and usage report list", cur),
                                       ("vpc flow log list", flows))
              if value is None]

    delivering = [r for r in (cur or []) if r.get("delivering", True)]
    if delivering:
        report = delivering[0]
        grain = GRAIN.get(report.get("time_unit"))
        limits = [grain] if grain else [
            f"an unrecorded granularity ({report.get('time_unit')}), so how "
            "far a window widens is not settled"]
        limits += ["external egress only, so a copy inside the account is "
                   "invisible",
                   "not attributable to an identity"]
        if not report.get("resources_included"):
            limits.append("resource level data is off, so bytes cannot be "
                          "split per store")
        return _rung(VOLUME, True, f"cost and usage report "
                     f"{report.get('name', '')}",
                     "egress bytes bound what could have left", limits)

    active = [f for f in (flows or []) if f.get("enabled")]
    if active:
        return _rung(VOLUME, True,
                     f"vpc flow logs on {active[0].get('resource_id', '')}",
                     "transferred bytes bound what could have left",
                     ["no object keys", "covers traffic through the VPC only",
                      "not attributable to an identity"])

    # An unread setting and an absent one are different answers, because the
    # bottom rung is the one that is supposed to always exist.
    if unread:
        return _rung(VOLUME, False, "cost and usage, vpc flow logs",
                     f"not read: {', '.join(unread)}, so whether a volume "
                     "bound exists is not settled")
    broken = [r.get("name", "") for r in (cur or [])
              if not r.get("delivering", True)]
    if broken:
        return _rung(VOLUME, False, "cost and usage",
                     f"report {broken[0]} is configured and not delivering")
    return _rung(VOLUME, False, "cost and usage, vpc flow logs",
                 "both were read and neither is configured")


def ladder(snap, arn, service, window=None, retention_days=None,
           now=None, allow_unverified=False):
    """Every rung, in resolution order, with why each is or is not available."""
    key_rungs = [_data_events(snap, arn, service, window, retention_days,
                              now, allow_unverified),
                 _server_access_log(snap, arn, service)]
    out = []
    best_key = next((r for r in key_rungs if r["available"]), None)
    out.append(best_key or key_rungs[0])
    if best_key:
        out.extend(r for r in key_rungs if r is not best_key and r["available"])
    out.append(_distribution_logs(snap, arn, service))
    out.append(_volume(snap, arn, service))
    return out


def resolution(snap, arn, service, window=None, retention_days=None,
               now=None, allow_unverified=False):
    """The highest available rung, and what it can and cannot settle."""
    rungs = ladder(snap, arn, service, window, retention_days, now,
                   allow_unverified)
    for name in ORDER[:-1]:
        hit = next((r for r in rungs if r["rung"] == name and r["available"]),
                   None)
        if hit:
            return {"resolution": name,
                    "can_name_objects": name == OBJECT_KEY,
                    "can_exclude": not hit["blocks"],
                    "blocks": hit["blocks"],
                    "source": hit["source"],
                    "why": hit["why"],
                    "limits": hit["limits"],
                    "rungs": rungs}
    return {"resolution": NO_EVIDENCE, "can_name_objects": False,
            "can_exclude": False, "blocks": [], "source": "",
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
