"""Collect the settings that decide what a breach can later be proven about.

Ruling access out is what shrinks a notification. Four things must hold at
once, and each can be absent on its own:

  covered         a trail selector names the store, or its type
  reads included  a write-only selector proves nothing about a read
  trail running   a trail stopped during the window has no events for it,
                  and stopping it is the first thing an attacker does
  window retained evidence outside the retention period is gone

Only all four license "covered, no event, so not accessed". Any one missing
turns that sentence into a guess.

Object-level detail needs a second source: data events record that an object
was read, S3 server access logging records which key. A store with the first
and not the second narrows a breach to a bucket but not to a person.

Nothing here decides a verdict; `analyze` does, from the file.
"""
from __future__ import annotations

from pathtriage import snapshot as S

NEEDED = (
    "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
    "cloudtrail:GetEventSelectors", "cloudtrail:ListEventDataStores",
    "s3:GetBucketLogging", "s3:GetBucketLifecycleConfiguration",
)


class RecordCollector:
    """Reads the evidence settings, per Region, and records what it cannot."""

    def __init__(self, session, collector):
        self.session = session
        self.c = collector

    def collect(self, snap) -> None:
        snap.records = {"trails": [], "event_data_stores": [],
                        "s3_access_logging": {}, "log_bucket_lifecycle": {}}
        for region in (snap.regions or []):
            self._trails(snap, region)
            self._event_data_stores(snap, region)
        self._bucket_logging(snap)

    # ------------------------------------------------------------------ trails

    def _trails(self, snap, region) -> None:
        ct = self.session.client("cloudtrail", region_name=region)
        described, ok = self.c._try(
            snap, "trail list", region,
            lambda: ct.describe_trails(includeShadowTrails=True)["trailList"])
        if not ok:
            return
        for t in described:
            arn = t.get("TrailARN", "")
            # The same multi-Region trail is described in every Region.
            if any(x["arn"] == arn for x in snap.records["trails"]):
                continue
            entry = {
                "arn": arn,
                "name": t.get("Name", ""),
                "home_region": t.get("HomeRegion", region),
                "multi_region": bool(t.get("IsMultiRegionTrail")),
                "organization_trail": bool(t.get("IsOrganizationTrail")),
                "includes_global_service_events": bool(
                    t.get("IncludeGlobalServiceEvents")),
                # The dispute is usually about what the log does not contain.
                "log_file_validation": bool(t.get("LogFileValidationEnabled")),
                "log_bucket": t.get("S3BucketName"),
                "log_bucket_prefix": t.get("S3KeyPrefix"),
                # Both are evidence destinations an attacker can reach: the key
                # that decrypts the log, and the group the log is copied to.
                "kms_key_id": t.get("KmsKeyId"),
                "cloudwatch_log_group_arn": t.get("CloudWatchLogsLogGroupArn"),
            }
            entry.update(self._status(snap, ct, arn))
            entry["selectors"] = self._selectors(snap, ct, arn)
            snap.records["trails"].append(entry)

    def _status(self, snap, ct, arn) -> dict:
        """Whether the trail is running, and when it last was not.

        A stop inside an incident window is the difference between an absent
        event meaning no access and meaning no recording.
        """
        got, ok = self.c._try(snap, "trail status", arn,
                              lambda: ct.get_trail_status(Name=arn))
        if not ok:
            return {"logging": None,
                    "latest_stop_logging_time": None,
                    "latest_start_logging_time": None}
        return {
            "logging": bool(got.get("IsLogging")),
            "latest_stop_logging_time": _iso(got.get("LatestStopLoggingTime")),
            "latest_start_logging_time": _iso(got.get("LatestStartLoggingTime")),
            "latest_delivery_error": got.get("LatestDeliveryError") or "",
        }

    def _selectors(self, snap, ct, arn) -> dict:
        """The selectors that decide which stores and actions are logged.

        A trail carries basic or advanced selectors, never both. Both shapes
        are kept as returned: folding them is a judgement, and a judgement
        belongs in `analyze` where it can be explained.
        """
        got, ok = self.c._try(snap, "trail event selectors", arn,
                              lambda: ct.get_event_selectors(TrailName=arn))
        if not ok:
            # Unknown coverage, which is not coverage of nothing.
            snap.gap("trail event selectors", arn, S.DENIED,
                     "coverage for every store this trail might record cannot "
                     "be decided")
            return {"basic": None, "advanced": None}
        return {"basic": got.get("EventSelectors"),
                "advanced": got.get("AdvancedEventSelectors")}

    # ------------------------------------------------------- retention of logs

    def _event_data_stores(self, snap, region) -> None:
        """CloudTrail Lake stores, whose retention is stated directly."""
        ct = self.session.client("cloudtrail", region_name=region)
        for page in self.c._pages_of(snap, "event data store list", region, ct,
                                     "list_event_data_stores"):
            for eds in page.get("EventDataStores", []):
                arn = eds.get("EventDataStoreArn", "")
                if any(x["arn"] == arn for x in snap.records["event_data_stores"]):
                    continue
                got, ok = self.c._try(
                    snap, "event data store", arn,
                    lambda a=arn: ct.get_event_data_store(EventDataStore=a))
                if not ok:
                    continue
                snap.records["event_data_stores"].append({
                    "arn": arn,
                    "name": got.get("Name", ""),
                    "status": got.get("Status", ""),
                    "retention_days": got.get("RetentionPeriod"),
                    "multi_region": bool(got.get("MultiRegionEnabled")),
                    "organization": bool(got.get("OrganizationEnabled")),
                    "advanced_selectors": got.get("AdvancedEventSelectors"),
                })

    def _bucket_logging(self, snap) -> None:
        """Server access logging per bucket, and the log bucket's lifecycle.

        Logging names the object key, so a bucket without it cannot be narrowed
        to records. The lifecycle caps every claim: a rule expiring logs after
        thirty days caps claims at thirty days.
        """
        s3 = self.session.client("s3")
        buckets = [r["name"] for r in snap.resources.values()
                   if r.get("type") == "AWS::S3::Bucket"]
        for name in buckets:
            got, ok = self.c._try(
                snap, "bucket server access logging", name,
                lambda n=name: s3.get_bucket_logging(Bucket=n))
            if ok:
                enabled = got.get("LoggingEnabled") or {}
                snap.records["s3_access_logging"][name] = {
                    "enabled": bool(enabled),
                    "target_bucket": enabled.get("TargetBucket"),
                    "target_prefix": enabled.get("TargetPrefix"),
                }
        wanted = {t.get("log_bucket") for t in snap.records["trails"]
                  if t.get("log_bucket")}
        wanted |= {v["target_bucket"] for v in
                   snap.records["s3_access_logging"].values()
                   if v.get("target_bucket")}
        for name in sorted(wanted):
            rules = self._lifecycle(snap, s3, name)
            snap.records["log_bucket_lifecycle"][name] = rules

    def _lifecycle(self, snap, s3, name):
        # No rule means nothing expires, which is a fact. An unread
        # configuration leaves retention unknown.
        got, settled = self.c._try_optional(
            snap, "log bucket lifecycle", name,
            lambda: s3.get_bucket_lifecycle_configuration(Bucket=name),
            ("NoSuchLifecycleConfiguration", "NoSuchBucket"))
        if not settled:
            return None
        if got is None:
            return []
        out = []
        for rule in got.get("Rules", []):
            out.append({
                "id": rule.get("ID", ""),
                "status": rule.get("Status", ""),
                "prefix": (rule.get("Filter") or {}).get("Prefix",
                                                         rule.get("Prefix", "")),
                "expiration_days": (rule.get("Expiration") or {}).get("Days"),
            })
        return out


def _iso(value):
    """A provider timestamp as text, so a snapshot stays plain JSON."""
    return value.isoformat() if hasattr(value, "isoformat") else value
