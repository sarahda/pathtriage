"""Collect the sources below object level, so the lower rungs can be read.

The ladder has four rungs and only the top one came from a collector. The
two below it reported "not available in this snapshot" whatever the account
held, which reads the same as "checked, and off". That is the confusion the
whole tool exists to prevent, so each source here is either collected or
recorded as a gap, never silently absent.

Billing is the bottom rung and the one that always exists. It carries no
object keys, so it cannot name what left, but egress bytes bound what could
have left, and a bound is what an investigation with no data events has.
"""
from __future__ import annotations

NEEDED = (
    "cloudfront:ListDistributions", "cloudfront:GetDistributionConfig",
    "ec2:DescribeFlowLogs", "cur:DescribeReportDefinitions",
    "s3:ListBucket",
)

# The CUR API lives in one Region whatever the account's own Region is.
CUR_REGION = "us-east-1"

# Listing every key in a large bucket costs a request per thousand and gives
# nothing the size question needs, so the listing stops and says it sampled.
SAMPLE_CAP = 5000


class LadderCollector:
    """Reads the request-level and volume sources, and records what it cannot."""

    def __init__(self, session, collector):
        self.session = session
        self.c = collector

    def _read(self, snap, what, scope, client, operation, **kwargs):
        """Pages, and whether the read finished.

        _pages_of returns a partial list with a gap recorded on failure, so a
        failed read and an empty account look the same in its return value.
        The gap count is what tells them apart, and the lower rungs turn on
        that difference.
        """
        before = len(snap.gaps or [])
        pages = self.c._pages_of(snap, what, scope, client, operation,
                                 **kwargs)
        return pages, len(snap.gaps or []) == before

    def collect(self, snap, object_stats_for=()) -> None:
        snap.records.setdefault("cloudfront", None)
        snap.records.setdefault("flow_logs", None)
        snap.records.setdefault("cost_and_usage", None)
        snap.records.setdefault("object_stats", {})
        self._distributions(snap)
        self._flow_logs(snap)
        self._cost_and_usage(snap)
        for bucket in object_stats_for:
            self._object_stats(snap, bucket)

    # -------------------------------------------------------------- cloudfront

    def _distributions(self, snap) -> None:
        cf = self.session.client("cloudfront", region_name=CUR_REGION)
        pages, ok = self._read(snap, "cloudfront distribution list",
                               "global", cf, "list_distributions")
        if not ok:
            return
        found = []
        for page in pages:
            for item in ((page.get("DistributionList") or {}).get("Items")
                         or []):
                found.append(self._distribution(snap, cf, item))
        snap.records["cloudfront"] = found

    def _distribution(self, snap, cf, item) -> dict:
        ident = item.get("Id", "")
        origins = [o.get("DomainName", "")
                   for o in ((item.get("Origins") or {}).get("Items") or [])]
        # The list does not carry the logging block, so each distribution is
        # read again for it.
        config, ok = self.c._try(
            snap, "cloudfront distribution config", ident,
            lambda i=ident: cf.get_distribution_config(
                Id=i)["DistributionConfig"])
        logging = (config.get("Logging") or {}) if ok else {}
        return {
            "id": ident,
            "domain": item.get("DomainName", ""),
            "enabled": item.get("Enabled"),
            "origins": origins,
            "logging": {
                "enabled": bool(logging.get("Enabled")) if ok else None,
                "bucket": logging.get("Bucket") or None,
                "prefix": logging.get("Prefix") or None,
                "cookies": logging.get("IncludeCookies"),
            },
        }

    # --------------------------------------------------------------- flow logs

    def _flow_logs(self, snap) -> None:
        found, read_any = [], False
        for region in (snap.regions or []):
            ec2 = self.session.client("ec2", region_name=region)
            pages, ok = self._read(snap, "vpc flow log list", region,
                                   ec2, "describe_flow_logs")
            if not ok:
                continue
            read_any = True
            for page in pages:
                for f in page.get("FlowLogs") or []:
                    found.append({
                        "id": f.get("FlowLogId", ""),
                        "region": region,
                        "resource_id": f.get("ResourceId", ""),
                        "traffic_type": f.get("TrafficType"),
                        "destination_type": f.get("LogDestinationType"),
                        "destination": f.get("LogDestination")
                        or f.get("LogGroupName"),
                        # A flow log can exist and be failing to deliver, so
                        # the status decides whether it is evidence.
                        "status": f.get("FlowLogStatus"),
                        "delivery": f.get("DeliverLogsStatus"),
                        "enabled": f.get("FlowLogStatus") == "ACTIVE"
                        and f.get("DeliverLogsStatus") != "FAILED",
                    })
        # None stays None when no Region answered, so an unread setting does
        # not read as an account with no flow logs.
        if read_any:
            snap.records["flow_logs"] = found

    # ----------------------------------------------------------- cost and usage

    def _cost_and_usage(self, snap) -> None:
        cur = self.session.client("cur", region_name=CUR_REGION)
        pages, ok = self._read(snap, "cost and usage report list",
                               CUR_REGION, cur,
                               "describe_report_definitions")
        if not ok:
            return
        found = []
        for page in pages:
            for r in page.get("ReportDefinitions") or []:
                schema = r.get("AdditionalSchemaElements") or []
                status = r.get("ReportStatus") or {}
                found.append({
                    "name": r.get("ReportName", ""),
                    # HOURLY, DAILY or MONTHLY, which sets how far a window of
                    # hours has to widen, so it is read rather than assumed.
                    "time_unit": r.get("TimeUnit"),
                    "resources_included": "RESOURCES" in schema,
                    "s3_bucket": r.get("S3Bucket"),
                    "last_status": status.get("lastStatus"),
                    "last_delivery": status.get("lastDelivery"),
                    "delivering": status.get("lastStatus") in (None, "SUCCESS"),
                })
        snap.records["cost_and_usage"] = found

    # -------------------------------------------------------- object size stats

    def _object_stats(self, snap, bucket) -> None:
        """Enough of the key listing to say what could not have left.

        A sample's smallest object is an upper bound on the true smallest, so
        the source is recorded and the size argument refuses to run on a
        sample rather than excluding an object that did leave.
        """
        s3 = self.session.client("s3", region_name=CUR_REGION)
        pages, ok = self._read(snap, "bucket object listing", bucket,
                               s3, "list_objects_v2", Bucket=bucket)
        if not ok:
            return
        count, total, smallest, largest, capped = 0, 0, None, None, False
        for page in pages:
            for obj in page.get("Contents") or []:
                size = obj.get("Size")
                if size is None:
                    continue
                count += 1
                total += size
                smallest = size if smallest is None else min(smallest, size)
                largest = size if largest is None else max(largest, size)
            if count >= SAMPLE_CAP:
                capped = True
                break
        snap.records["object_stats"][bucket] = {
            "count": count, "total_bytes": total,
            "smallest_bytes": smallest, "largest_bytes": largest,
            "source": "sample" if capped else "complete",
            "cap": SAMPLE_CAP if capped else None,
        }
