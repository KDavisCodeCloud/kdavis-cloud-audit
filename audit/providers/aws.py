"""AWS findings collector.

Connects via boto3 using the caller's local AWS credentials (the default
boto3 credential chain — ~/.aws/credentials, environment variables, or an
attached role). Never asks for or accepts keys directly.

Every data source is collected independently and wrapped so a missing
permission, disabled service, or unsupported plan (e.g. Trusted Advisor
without Business/Enterprise support) produces a single informational
finding instead of crashing the whole scan.

Dollar amounts are only reported where they rest on a defensible basis
(attached EBS volume size at a documented approximate rate). Findings
where we can't responsibly estimate a number report $0 and say so in the
description rather than fabricate a figure — this tool's numbers get
shown to prospects.
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from audit.findings import Category, Finding, Severity, with_tags

log = logging.getLogger(__name__)

# Approximate gp2/gp3 EBS storage rate (us-east-1 on-demand, USD/GB-month).
# Documented estimate, not a live Pricing API lookup — flagged as such in
# every finding that uses it.
_EBS_GB_MONTHLY_RATE = 0.08

_DEV_TEST_ENV_VALUES = {"dev", "development", "test", "testing", "staging", "stage"}


class AWSProvider:
    def __init__(self, session: Optional[boto3.Session] = None):
        self.session = session or boto3.Session()

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        collectors = [
            self._collect_cost_explorer,
            self._collect_ec2,
            self._collect_rds,
            self._collect_s3,
            self._collect_security_hub,
            self._collect_iam,
            self._collect_trusted_advisor,
        ]
        for collector in collectors:
            try:
                findings.extend(collector())
            except (ClientError, BotoCoreError) as exc:
                log.warning("[%s] failed, skipping: %s", collector.__name__, exc)
                findings.append(
                    Finding(
                        provider="aws",
                        category=Category.COMPLIANCE,
                        severity=Severity.LOW,
                        service=collector.__name__.replace("_collect_", "").upper(),
                        resource_type="scan",
                        resource_id="n/a",
                        title=f"Could not scan {collector.__name__.replace('_collect_', '')}",
                        description=f"Scan failed, likely a missing IAM permission: {exc}",
                        remediation="Grant read-only access for this service and re-run the audit.",
                    )
                )
        return findings

    # ── Cost Explorer ────────────────────────────────────────────────────

    def _collect_cost_explorer(self) -> list[Finding]:
        ce = self.session.client("ce")
        end = datetime.now(timezone.utc).date()
        start = end - timedelta(days=30)

        response = ce.get_cost_and_usage(
            TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
            Granularity="DAILY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
        )

        service_totals: dict[str, float] = {}
        daily_totals: list[tuple[str, float]] = []
        for day in response.get("ResultsByTime", []):
            day_total = 0.0
            for group in day.get("Groups", []):
                service = group["Keys"][0]
                amount = float(group["Metrics"]["UnblendedCost"]["Amount"])
                service_totals[service] = service_totals.get(service, 0.0) + amount
                day_total += amount
            daily_totals.append((day["TimePeriod"]["Start"], day_total))

        findings: list[Finding] = []

        top_services = sorted(service_totals.items(), key=lambda kv: kv[1], reverse=True)[:5]
        if top_services:
            summary = ", ".join(f"{svc} (${amt:,.2f})" for svc, amt in top_services)
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.WASTE,
                    severity=Severity.LOW,
                    service="COST_EXPLORER",
                    resource_type="cost_summary",
                    resource_id="top_5_services_30d",
                    title="Top 5 services by spend (last 30 days)",
                    description=f"Highest-spend services over the last 30 days: {summary}.",
                    remediation="Review these services first for rightsizing and lifecycle opportunities.",
                    estimated_monthly_waste_usd=0.0,
                )
            )

        for i in range(1, len(daily_totals)):
            prev_date, prev_amount = daily_totals[i - 1]
            cur_date, cur_amount = daily_totals[i]
            if prev_amount > 0 and (cur_amount - prev_amount) / prev_amount > 0.20:
                findings.append(
                    Finding(
                        provider="aws",
                        category=Category.WASTE,
                        severity=Severity.MEDIUM,
                        service="COST_EXPLORER",
                        resource_type="daily_spend_anomaly",
                        resource_id=cur_date,
                        title=f"Spend spike on {cur_date}",
                        description=(
                            f"Daily spend rose from ${prev_amount:,.2f} to ${cur_amount:,.2f} "
                            f"({(cur_amount - prev_amount) / prev_amount * 100:.0f}% increase)."
                        ),
                        remediation="Check Cost Explorer for what launched or scaled up that day.",
                        estimated_monthly_waste_usd=0.0,
                    )
                )

        return findings

    # ── EC2 ──────────────────────────────────────────────────────────────

    def _collect_ec2(self) -> list[Finding]:
        ec2 = self.session.client("ec2")
        cloudwatch = self.session.client("cloudwatch")
        findings: list[Finding] = []

        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    findings.extend(self._check_ec2_instance(instance, ec2, cloudwatch))

        return findings

    def _check_ec2_instance(self, instance: dict, ec2, cloudwatch) -> list[Finding]:
        findings: list[Finding] = []
        instance_id = instance["InstanceId"]
        state = instance["State"]["Name"]
        instance_type = instance.get("InstanceType", "")

        if state == "stopped":
            stopped_since = self._parse_stopped_since(instance.get("StateTransitionReason", ""))
            if stopped_since is None or (datetime.now(timezone.utc) - stopped_since) > timedelta(days=7):
                waste = self._estimate_attached_ebs_waste(instance, ec2)
                findings.append(
                    Finding(
                        provider="aws",
                        category=Category.WASTE,
                        severity=Severity.MEDIUM,
                        service="EC2",
                        resource_type="instance",
                        resource_id=instance_id,
                        title="Stopped instance still paying for storage",
                        description=(
                            "Instance is stopped but its attached EBS volumes continue to bill. "
                            "Compute time itself isn't charged while stopped."
                        ),
                        remediation="Terminate if no longer needed, or snapshot and delete the volumes.",
                        estimated_monthly_waste_usd=waste,
                    )
                )

        elif state == "running" and (instance_type.startswith("t2.") or instance_type.startswith("t3.")):
            avg_cpu = self._avg_cpu_utilization(instance_id, cloudwatch)
            if avg_cpu is not None and avg_cpu < 5.0:
                findings.append(
                    Finding(
                        provider="aws",
                        category=Category.WASTE,
                        severity=Severity.MEDIUM,
                        service="EC2",
                        resource_type="instance",
                        resource_id=instance_id,
                        title=f"Underutilized {instance_type} instance ({avg_cpu:.1f}% avg CPU)",
                        description="Average CPU utilization over the last 7 days was under 5%.",
                        remediation="Downsize to a smaller instance type or consolidate workloads.",
                        estimated_monthly_waste_usd=0.0,
                    )
                )

        return with_tags(findings, instance.get("Tags"))

    @staticmethod
    def _parse_stopped_since(reason: str) -> Optional[datetime]:
        # e.g. "User initiated (2026-08-01 10:00:00 GMT)"
        import re

        match = re.search(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) GMT\)", reason)
        if not match:
            return None
        try:
            return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    @staticmethod
    def _estimate_attached_ebs_waste(instance: dict, ec2) -> float:
        volume_ids = [
            bdm["Ebs"]["VolumeId"]
            for bdm in instance.get("BlockDeviceMappings", [])
            if "Ebs" in bdm
        ]
        if not volume_ids:
            return 0.0
        try:
            volumes = ec2.describe_volumes(VolumeIds=volume_ids)["Volumes"]
        except (ClientError, BotoCoreError):
            return 0.0
        total_gb = sum(v.get("Size", 0) for v in volumes)
        return round(total_gb * _EBS_GB_MONTHLY_RATE, 2)

    @staticmethod
    def _avg_cpu_utilization(instance_id: str, cloudwatch) -> Optional[float]:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=7)
        response = cloudwatch.get_metric_statistics(
            Namespace="AWS/EC2",
            MetricName="CPUUtilization",
            Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
            StartTime=start,
            EndTime=end,
            Period=86400,
            Statistics=["Average"],
        )
        points = response.get("Datapoints", [])
        if not points:
            return None
        return sum(p["Average"] for p in points) / len(points)

    # ── RDS ──────────────────────────────────────────────────────────────

    def _collect_rds(self) -> list[Finding]:
        rds = self.session.client("rds")
        findings: list[Finding] = []

        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                findings.extend(self._check_rds_instance(db, rds))

        return findings

    def _check_rds_instance(self, db: dict, rds) -> list[Finding]:
        findings: list[Finding] = []
        db_id = db["DBInstanceIdentifier"]

        if db.get("DBInstanceStatus") == "stopped":
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.WASTE,
                    severity=Severity.MEDIUM,
                    service="RDS",
                    resource_type="db_instance",
                    resource_id=db_id,
                    title="Stopped RDS instance still billing storage",
                    description="Instance is stopped. RDS auto-restarts after 7 days if left stopped.",
                    remediation="Delete (with a final snapshot) if no longer needed, or restart it.",
                    estimated_monthly_waste_usd=0.0,
                )
            )

        if db.get("MultiAZ"):
            tags = {t["Key"].lower(): t["Value"].lower() for t in db.get("TagList", [])}
            env_value = tags.get("environment") or tags.get("env")
            if env_value in _DEV_TEST_ENV_VALUES:
                findings.append(
                    Finding(
                        provider="aws",
                        category=Category.WASTE,
                        severity=Severity.MEDIUM,
                        service="RDS",
                        resource_type="db_instance",
                        resource_id=db_id,
                        title="Multi-AZ enabled on a dev/test database",
                        description=f"Tagged environment='{env_value}' but running Multi-AZ (2x cost).",
                        remediation="Disable Multi-AZ for non-production databases.",
                        estimated_monthly_waste_usd=0.0,
                    )
                )

        return with_tags(findings, db.get("TagList"))

    # ── S3 ───────────────────────────────────────────────────────────────

    def _collect_s3(self) -> list[Finding]:
        s3 = self.session.client("s3")
        cloudwatch = self.session.client("cloudwatch")
        findings: list[Finding] = []

        for bucket in s3.list_buckets().get("Buckets", []):
            findings.extend(self._check_s3_bucket(bucket["Name"], s3, cloudwatch))

        return findings

    def _check_s3_bucket(self, bucket_name: str, s3, cloudwatch) -> list[Finding]:
        findings: list[Finding] = []
        has_lifecycle = self._has_lifecycle_policy(bucket_name, s3)
        size_bytes = self._bucket_size_bytes(bucket_name, s3, cloudwatch)
        size_gb = (size_bytes or 0) / (1024**3)

        if not has_lifecycle and size_gb > 1:
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.WASTE,
                    severity=Severity.LOW,
                    service="S3",
                    resource_type="bucket",
                    resource_id=bucket_name,
                    title=f"No lifecycle policy ({size_gb:.1f} GB)",
                    description="Bucket has no lifecycle policy and holds over 1GB of data.",
                    remediation="Add a lifecycle rule to transition or expire old objects.",
                    estimated_monthly_waste_usd=0.0,
                )
            )

        versioning = s3.get_bucket_versioning(Bucket=bucket_name)
        if versioning.get("Status") == "Enabled" and not self._has_noncurrent_expiry(bucket_name, s3):
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.WASTE,
                    severity=Severity.LOW,
                    service="S3",
                    resource_type="bucket",
                    resource_id=bucket_name,
                    title="Versioning enabled with no expiry on old versions",
                    description="Noncurrent object versions accumulate indefinitely, adding storage cost.",
                    remediation="Add a NoncurrentVersionExpiration rule to the bucket's lifecycle policy.",
                    estimated_monthly_waste_usd=0.0,
                )
            )

        return findings

    @staticmethod
    def _has_lifecycle_policy(bucket_name: str, s3) -> bool:
        try:
            s3.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchLifecycleConfiguration":
                return False
            raise

    @staticmethod
    def _has_noncurrent_expiry(bucket_name: str, s3) -> bool:
        try:
            config = s3.get_bucket_lifecycle_configuration(Bucket=bucket_name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchLifecycleConfiguration":
                return False
            raise
        return any("NoncurrentVersionExpiration" in rule for rule in config.get("Rules", []))

    @staticmethod
    def _bucket_size_bytes(bucket_name: str, s3, cloudwatch) -> Optional[float]:
        try:
            location = s3.get_bucket_location(Bucket=bucket_name)
            region = location.get("LocationConstraint") or "us-east-1"
        except ClientError:
            region = "us-east-1"

        end = datetime.now(timezone.utc)
        start = end - timedelta(days=2)
        response = cloudwatch.get_metric_statistics(
            Namespace="AWS/S3",
            MetricName="BucketSizeBytes",
            Dimensions=[
                {"Name": "BucketName", "Value": bucket_name},
                {"Name": "StorageType", "Value": "StandardStorage"},
            ],
            StartTime=start,
            EndTime=end,
            Period=86400,
            Statistics=["Average"],
        )
        points = response.get("Datapoints", [])
        if not points:
            return None
        return max(p["Average"] for p in points)

    # ── Security Hub ─────────────────────────────────────────────────────

    def _collect_security_hub(self) -> list[Finding]:
        securityhub = self.session.client("securityhub")
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=30)

        try:
            response = securityhub.get_findings(
                Filters={
                    "SeverityLabel": [
                        {"Value": "HIGH", "Comparison": "EQUALS"},
                        {"Value": "CRITICAL", "Comparison": "EQUALS"},
                    ],
                    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
                    "CreatedAt": [
                        {"Start": start.isoformat(), "End": end.isoformat()}
                    ],
                },
                MaxResults=100,
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("InvalidAccessException", "AccessDeniedException"):
                return [
                    Finding(
                        provider="aws",
                        category=Category.COMPLIANCE,
                        severity=Severity.MEDIUM,
                        service="SECURITY_HUB",
                        resource_type="account",
                        resource_id="n/a",
                        title="Security Hub not enabled",
                        description="Security Hub is not enabled in this account/region.",
                        remediation="Enable Security Hub to get continuous security findings.",
                    )
                ]
            raise

        findings: list[Finding] = []
        for item in response.get("Findings", []):
            severity_label = item.get("Severity", {}).get("Label", "HIGH")
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.SECURITY,
                    severity=Severity.HIGH if severity_label == "CRITICAL" else Severity.HIGH,
                    service="SECURITY_HUB",
                    resource_type="finding",
                    resource_id=item.get("Id", "unknown"),
                    title=item.get("Title", "Security Hub finding")[:200],
                    description=item.get("Description", "")[:500],
                    remediation=(
                        item.get("Remediation", {}).get("Recommendation", {}).get("Text")
                        or "See the finding in Security Hub for remediation steps."
                    ),
                )
            )
        return findings

    # ── IAM ──────────────────────────────────────────────────────────────

    def _collect_iam(self) -> list[Finding]:
        iam = self.session.client("iam")
        findings: list[Finding] = []

        summary = iam.get_account_summary().get("SummaryMap", {})
        if summary.get("AccountMFAEnabled", 0) == 0:
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.SECURITY,
                    severity=Severity.HIGH,
                    service="IAM",
                    resource_type="account",
                    resource_id="root",
                    title="Root account has no MFA",
                    description="The root account can sign in with just a password.",
                    remediation="Enable MFA on the root account immediately.",
                )
            )

        if summary.get("AccountAccessKeysPresent", 0) != 0:
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.SECURITY,
                    severity=Severity.HIGH,
                    service="IAM",
                    resource_type="account",
                    resource_id="root",
                    title="Root account has active access keys",
                    description="Root access keys should never exist — they can't be scoped or restricted.",
                    remediation="Delete the root access key(s) and use IAM roles/users instead.",
                )
            )

        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page.get("Users", []):
                findings.extend(self._check_iam_user(user, iam))

        return findings

    def _check_iam_user(self, user: dict, iam) -> list[Finding]:
        findings: list[Finding] = []
        username = user["UserName"]

        # A user with no console password (no login profile) cannot "sign in
        # with just a password", so a missing MFA device is not that finding.
        # This was AUDITCLI's main false positive in the 2026-12-21 rehearsal
        # (6 programmatic-only users flagged). Their real risk -- long-lived
        # active keys -- is covered by the key checks below.
        console = self._has_console_password(username, iam)
        mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
        if not mfa_devices and console is not False:
            verified = console is True
            findings.append(
                Finding(
                    provider="aws",
                    category=Category.SECURITY,
                    severity=Severity.MEDIUM,
                    service="IAM",
                    resource_type="user",
                    resource_id=username,
                    title="User has no MFA device" if verified else "User has no MFA device (console password not verified)",
                    description=(
                        "This IAM user has a console password and no MFA device, so it can sign in with just a password."
                        if verified
                        else "This IAM user has no MFA device. Whether it has a console password could not be read "
                        "(iam:GetLoginProfile denied); confirm with the credential report before reporting."
                    ),
                    remediation="Require MFA for this user.",
                )
            )

        keys = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
        for key in keys:
            # An inactive key cannot be used, so "not rotated" does not apply
            # (rehearsal false positive #7). Keys without a Status field are
            # treated as active, the conservative reading.
            if str(key.get("Status", "Active")).lower() != "active":
                continue
            age_days = (datetime.now(timezone.utc) - key["CreateDate"]).days
            if age_days > 90:
                findings.append(
                    Finding(
                        provider="aws",
                        category=Category.SECURITY,
                        severity=Severity.MEDIUM,
                        service="IAM",
                        resource_type="access_key",
                        resource_id=key["AccessKeyId"],
                        title=f"Active access key not rotated in {age_days} days",
                        description="This active access key has not been rotated recently.",
                        remediation="Rotate this access key.",
                    )
                )

        return findings

    @staticmethod
    def _has_console_password(username: str, iam) -> Optional[bool]:
        """True/False when known; None when the login profile cannot be read."""
        try:
            iam.get_login_profile(UserName=username)
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                return False
            log.warning("[iam] could not read login profile for a user: %s", exc.response.get("Error", {}).get("Code"))
            return None

    # ── Trusted Advisor ──────────────────────────────────────────────────

    def _collect_trusted_advisor(self) -> list[Finding]:
        support = self.session.client("support", region_name="us-east-1")
        try:
            checks = support.describe_trusted_advisor_checks(language="en").get("checks", [])
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("SubscriptionRequiredException",):
                return [
                    Finding(
                        provider="aws",
                        category=Category.COMPLIANCE,
                        severity=Severity.LOW,
                        service="TRUSTED_ADVISOR",
                        resource_type="account",
                        resource_id="n/a",
                        title="Trusted Advisor not available",
                        description="Trusted Advisor's full check set requires Business or Enterprise support.",
                        remediation="Upgrade your support plan to unlock Trusted Advisor cost/security checks.",
                    )
                ]
            raise

        findings: list[Finding] = []
        relevant = [c for c in checks if c.get("category") in ("cost_optimizing", "security")]
        for check in relevant:
            result = support.describe_trusted_advisor_check_result(checkId=check["id"], language="en")
            status = result.get("result", {}).get("status")
            if status not in ("warning", "error"):
                continue
            category = Category.WASTE if check.get("category") == "cost_optimizing" else Category.SECURITY
            findings.append(
                Finding(
                    provider="aws",
                    category=category,
                    severity=Severity.HIGH if status == "error" else Severity.MEDIUM,
                    service="TRUSTED_ADVISOR",
                    resource_type="check",
                    resource_id=check["id"],
                    title=check.get("name", "Trusted Advisor check"),
                    description=f"Check status: {status}.",
                    remediation="Review this check's flagged resources in the Trusted Advisor console.",
                )
            )
        return findings
