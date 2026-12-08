"""Enumerate the data stores a breach is scoped against.

An IAM-only snapshot has identities and no rows, so it can say who holds a
permission and nothing about what a breach would expose.

Four store types: S3 (bulk personal data), DynamoDB and RDS (rows), Secrets
Manager (credentials, which extend a breach). Resource policies come with
them, because without one the reach count is wrong in both directions: a
bucket policy can admit an identity no IAM policy mentions, and can deny one
every IAM policy allows.
"""
from __future__ import annotations

from pathtriage import snapshot as S

S3 = "AWS::S3::Bucket"
DYNAMODB = "AWS::DynamoDB::Table"
RDS = "AWS::RDS::DBInstance"
SECRET = "AWS::SecretsManager::Secret"

NEEDED = (
    "ec2:DescribeRegions",
    "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketPolicy",
    "dynamodb:ListTables", "dynamodb:DescribeTable",
    "dynamodb:GetResourcePolicy",
    "rds:DescribeDBInstances",
    "secretsmanager:ListSecrets", "secretsmanager:GetResourcePolicy",
)


class ResourceCollector:
    """Walks the Regions of an account and records the stores it finds.

    A store that cannot be listed becomes a gap, never a silent omission: a
    missing store reads as a store with no exposure.
    """

    def __init__(self, session, collector):
        self.session = session
        # The identity collector already knows how to turn a refused call into
        # a recorded gap, so the same helper is reused rather than repeated.
        self.c = collector

    def regions(self, snap) -> list:
        """Regions to walk, read from the account rather than listed in code."""
        if self.c.regions:
            return list(self.c.regions)
        got, ok = self.c._try(
            snap, "region list", "account",
            lambda: [r["RegionName"] for r in
                     self.session.client("ec2").describe_regions()["Regions"]])
        if ok and got:
            return sorted(got)
        snap.gap("region list", "account", S.DENIED,
                 "ec2:DescribeRegions was refused, so only the session Region "
                 "was walked and stores elsewhere are not in this snapshot")
        configured = self.session.region_name
        return [configured] if configured else []

    # ------------------------------------------------------------------ stores

    def collect(self, snap) -> None:
        regions = self.regions(snap)
        snap.regions = regions
        self._buckets(snap)                      # S3 listing is account wide
        for region in regions:
            self._tables(snap, region)
            self._databases(snap, region)
            self._secrets(snap, region)

    def _add(self, snap, arn, store_type, name, region, policy=None, extra=None):
        entry = {"type": store_type, "name": name, "region": region,
                 "resource_policy": policy}
        if extra:
            entry.update(extra)
        snap.resources[arn] = entry

    def _buckets(self, snap) -> None:
        listed, ok = self.c._try(
            snap, "bucket list", "account",
            lambda: self.session.client("s3").list_buckets()["Buckets"])
        if not ok:
            return
        s3 = self.session.client("s3")
        for b in listed:
            name = b["Name"]
            # The Region decides which trail could have covered the bucket.
            where, ok = self.c._try(
                snap, "bucket region", name,
                lambda n=name: s3.get_bucket_location(Bucket=n).get(
                    "LocationConstraint"))
            region = where or "us-east-1" if ok else None
            if not ok:
                snap.gap("bucket region", name, S.DENIED,
                         "without the Region, trail coverage for this bucket "
                         "cannot be decided")
            policy = self._bucket_policy(snap, s3, name)
            self._add(snap, f"arn:aws:s3:::{name}", S3, name, region, policy)

    def _bucket_policy(self, snap, s3, name):
        # No policy is a fact. A refused read is a gap.
        import json
        got, _ = self.c._try_optional(
            snap, "bucket policy", name,
            lambda: s3.get_bucket_policy(Bucket=name)["Policy"],
            ("NoSuchBucketPolicy", "NoSuchBucket"))
        return json.loads(got) if isinstance(got, str) else got

    def _tables(self, snap, region) -> None:
        ddb = self.session.client("dynamodb", region_name=region)
        for page in self.c._pages_of(snap, "table list", region, ddb, "list_tables"):
            for name in page.get("TableNames", []):
                described, ok = self.c._try(
                    snap, "table description", f"{region}/{name}",
                    lambda n=name: ddb.describe_table(TableName=n)["Table"])
                if not ok:
                    continue
                arn = described.get("TableArn", f"{region}/{name}")
                policy = self._resource_policy(
                    snap, "table resource policy", f"{region}/{name}",
                    lambda a=arn: ddb.get_resource_policy(ResourceArn=a)["Policy"])
                self._add(snap, arn, DYNAMODB, name, region, policy,
                          # The closest the provider gives to a record count.
                          # Named approximate so no report prints it as exact.
                          {"item_count_approximate": described.get("ItemCount"),
                           "stream_enabled": bool(
                               (described.get("StreamSpecification") or {})
                               .get("StreamEnabled"))})

    def _databases(self, snap, region) -> None:
        rds = self.session.client("rds", region_name=region)
        for page in self.c._pages_of(snap, "database list", region, rds,
                                     "describe_db_instances"):
            for db in page.get("DBInstances", []):
                arn = db.get("DBInstanceArn", "")
                self._add(snap, arn, RDS, db.get("DBInstanceIdentifier", ""),
                          region, None,
                          # RDS does not write row reads to CloudTrail, so the
                          # export list is the only evidence setting there is.
                          {"log_exports": db.get("EnabledCloudwatchLogsExports") or [],
                           "engine": db.get("Engine", ""),
                           "publicly_accessible": bool(db.get("PubliclyAccessible"))})

    def _secrets(self, snap, region) -> None:
        sm = self.session.client("secretsmanager", region_name=region)
        for page in self.c._pages_of(snap, "secret list", region, sm,
                                     "list_secrets"):
            for s in page.get("SecretList", []):
                arn = s.get("ARN", "")
                name = s.get("Name", "")
                policy = self._resource_policy(
                    snap, "secret resource policy", f"{region}/{name}",
                    lambda a=arn: sm.get_resource_policy(SecretId=a).get(
                        "ResourcePolicy"))
                self._add(snap, arn, SECRET, name, region, policy)

    def _resource_policy(self, snap, what, scope, call):
        """A resource policy, where the provider may legitimately have none."""
        import json
        raw, _ = self.c._try_optional(
            snap, what, scope, call,
            ("ResourceNotFoundException", "PolicyNotFoundException",
             "NoSuchResourcePolicy"))
        if raw in (None, ""):
            return None
        return json.loads(raw) if isinstance(raw, str) else raw
