"""Azure findings collector.

Connects via azure-identity's DefaultAzureCredential, which picks up the
local `az login` session automatically — never asks for or accepts a
service principal secret directly. The subscription to scan is read from
AZURE_SUBSCRIPTION_ID if set, otherwise from `az account show` (the
currently active `az` CLI subscription).

Every data source is collected independently and wrapped so a missing
permission or unavailable API produces a single informational finding
instead of crashing the whole scan — same pattern as providers/aws.py.

Dollar amounts follow the same honesty rule as the AWS provider: only
reported where they rest on a defensible basis (attached managed disk size
at a documented approximate rate). Everything else reports $0 and says so.
"""

import logging
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Optional

from azure.core.exceptions import ClientAuthenticationError, ResourceNotFoundError
from azure.identity import DefaultAzureCredential
from azure.mgmt.advisor import AdvisorManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.costmanagement import CostManagementClient
from azure.mgmt.costmanagement.models import (
    QueryAggregation,
    QueryDataset,
    QueryDefinition,
    QueryGrouping,
    QueryTimePeriod,
)
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.security import SecurityCenter
from azure.mgmt.storage import StorageManagementClient

from audit.findings import Category, Finding, Severity
from audit.providers.azure_verify import (
    UNVERIFIED,
    ResourceVerifier,
    Verification,
    target_resource_id,
)

log = logging.getLogger(__name__)

# Approximate Standard SSD managed disk rate (USD/GB-month) — a documented
# estimate, not a live Retail Prices API lookup, same caveat as the AWS
# provider's EBS estimate.
_DISK_GB_MONTHLY_RATE = 0.05


def _az_tags(resource) -> dict:
    """Lower-cased tags of an Azure SDK resource, {} when absent (scope filter only)."""
    tags = getattr(resource, "tags", None)
    if not isinstance(tags, dict):
        return {}
    return {str(k).lower(): str(v if v is not None else "").lower() for k, v in tags.items() if k}


def _iso(value) -> str:
    """Provider timestamp as ISO-8601 text ('' when absent)."""
    if value is None:
        return ""
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


class AzureConfigError(Exception):
    """Raised when there's no way to determine which subscription to scan."""


def _get_subscription_id() -> str:
    import os

    env_value = os.environ.get("AZURE_SUBSCRIPTION_ID")
    if env_value:
        return env_value

    try:
        result = subprocess.run(
            ["az", "account", "show", "--query", "id", "-o", "tsv"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        subscription_id = result.stdout.strip()
        if subscription_id:
            return subscription_id
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        log.debug("az CLI subscription lookup failed: %s", exc)

    raise AzureConfigError(
        "Could not determine which Azure subscription to scan. Run `az login` "
        "(and `az account set --subscription <id>` if you have more than one), "
        "or set AZURE_SUBSCRIPTION_ID in .env."
    )


class AzureProvider:
    def __init__(self, credential=None, subscription_id: Optional[str] = None):
        self.credential = credential or DefaultAzureCredential()
        self.subscription_id = subscription_id or _get_subscription_id()
        self.scope = f"/subscriptions/{self.subscription_id}"
        # Pass-through recommendations whose resource is gone or whose state no longer matches the advice.
        # Kept OUT of collect()'s return value (never shown as findings) but recorded here, with reasons,
        # so callers can count and report them instead of silently dropping them.
        self.suppressed: list[Finding] = []
        self.verifier = ResourceVerifier(
            self.subscription_id,
            lambda: ResourceManagementClient(self.credential, self.subscription_id),
            lambda: ComputeManagementClient(self.credential, self.subscription_id),
        )

    def collect(self) -> list[Finding]:
        """Every presentable finding: native ones plus pass-through recommendations that are verified
        (actionable) or unverified (labeled, not actionable). Suppressed ones go to ``self.suppressed``."""
        findings: list[Finding] = []
        self.suppressed = []
        collectors = [
            self._collect_cost_management,
            self._collect_advisor,
            self._collect_vms,
            self._collect_unattached_disks,
            self._collect_storage_accounts,
            self._collect_storage_secure_transfer,
            self._collect_storage_public_access,
            self._collect_nsg_open_management_ports,
            self._collect_security_center,
            self._collect_empty_resource_groups,
        ]
        for collector in collectors:
            try:
                findings.extend(collector())
            except ClientAuthenticationError as exc:
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.COMPLIANCE,
                        severity=Severity.LOW,
                        service=collector.__name__.replace("_collect_", "").upper(),
                        resource_type="scan",
                        resource_id="n/a",
                        title="Azure authentication failed",
                        description=f"Run `az login` and try again: {exc}",
                        remediation="Run `az login`, then re-run the audit.",
                    )
                )
            except Exception as exc:  # noqa: BLE001 - graceful degradation by design, mirrors providers/aws.py
                log.warning("[%s] failed, skipping: %s", collector.__name__, exc)
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.COMPLIANCE,
                        severity=Severity.LOW,
                        service=collector.__name__.replace("_collect_", "").upper(),
                        resource_type="scan",
                        resource_id="n/a",
                        title=f"Could not scan {collector.__name__.replace('_collect_', '')}",
                        description=f"Scan failed, likely a missing role assignment: {exc}",
                        remediation="Grant Reader access for this service and re-run the audit.",
                    )
                )
        self.suppressed = [f for f in findings if f.suppressed]
        return [f for f in findings if not f.suppressed]

    # ── Cost Management ──────────────────────────────────────────────────

    def _collect_cost_management(self) -> list[Finding]:
        client = CostManagementClient(self.credential)
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=30)

        parameters = QueryDefinition(
            type="ActualCost",
            timeframe="Custom",
            time_period=QueryTimePeriod(from_property=start, to=end),
            dataset=QueryDataset(
                granularity="None",
                aggregation={"totalCost": QueryAggregation(name="Cost", function="Sum")},
                grouping=[QueryGrouping(type="Dimension", name="ResourceGroup")],
            ),
        )
        result = client.query.usage(scope=self.scope, parameters=parameters)
        props = result.properties if result else None
        if not props or not props.rows:
            return []

        columns = [c.name for c in props.columns]
        cost_idx = columns.index("Cost") if "Cost" in columns else 0
        rg_idx = columns.index("ResourceGroup") if "ResourceGroup" in columns else 1

        by_rg = sorted(props.rows, key=lambda row: row[cost_idx], reverse=True)[:5]
        if not by_rg:
            return []

        summary = ", ".join(f"{row[rg_idx]} (${row[cost_idx]:,.2f})" for row in by_rg)
        return [
            Finding(
                provider="azure",
                category=Category.WASTE,
                severity=Severity.LOW,
                service="COST_MANAGEMENT",
                resource_type="cost_summary",
                resource_id="top_5_resource_groups_30d",
                title="Top 5 resource groups by spend (last 30 days)",
                description=f"Highest-spend resource groups over the last 30 days: {summary}.",
                remediation="Review these resource groups first for rightsizing and cleanup.",
            )
        ]

    # ── Advisor ──────────────────────────────────────────────────────────

    def _collect_advisor(self) -> list[Finding]:
        """Advisor Cost + Security recommendations, each verified against live ARM state first.

        Advisor lags real state by up to a day or two, so a recommendation is only actionable after
        its resource is confirmed to exist (and, for VM power-state advice, to still be in the state
        the advice assumes). See audit/providers/azure_verify.py for the outcomes."""
        client = AdvisorManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for category, finding_category in (("Cost", Category.WASTE), ("Security", Category.SECURITY)):
            recommendations = client.recommendations.list(filter=f"Category eq '{category}'")
            for rec in recommendations:
                problem = rec.short_description.problem if rec.short_description else None
                metadata = getattr(rec, "resource_metadata", None)
                resource_id = target_resource_id(getattr(rec, "id", None), getattr(metadata, "resource_id", None))
                verification = self._verify(resource_id, getattr(rec, "recommendation_type_id", None), problem)
                findings.append(
                    self._passthrough_finding(
                        source="azure_advisor",
                        source_label="Azure Advisor",
                        provider_ref=str(getattr(rec, "name", None) or ""),
                        provider_updated_at=_iso(getattr(rec, "last_updated", None)),
                        verification=verification,
                        category=finding_category,
                        severity=Severity.HIGH if rec.impact == "High" else Severity.MEDIUM,
                        service="ADVISOR",
                        resource_type=rec.impacted_field or "resource",
                        resource_id=rec.impacted_value or rec.id or "unknown",
                        title=(problem or "Advisor recommendation")[:200],
                        description=(rec.short_description.solution if rec.short_description else "")[:500],
                        remediation=rec.short_description.solution if rec.short_description else "See Azure Advisor for details.",
                    )
                )
        return findings

    def _verify(self, resource_id, recommendation_type_id=None, problem=None) -> Verification:
        try:
            return self.verifier.verify(resource_id, recommendation_type_id, problem)
        except Exception as exc:  # noqa: BLE001 - verification must never crash or silently pass a rec
            log.warning("verification failed unexpectedly: %s", exc)
            return Verification(UNVERIFIED, f"verification error ({type(exc).__name__}); not checked")

    @staticmethod
    def _passthrough_finding(*, source, source_label, provider_ref, provider_updated_at, verification,
                             title, description, **fields) -> Finding:
        """A provider recommendation as a Finding, carrying provenance and its verification outcome.

        Verified: worded as reported by the provider, confirmed at scan time. Unverified: labeled as such
        in the title so no reader (or downstream grouping) can mistake it for an actionable item."""
        as_of = f" (last updated {provider_updated_at})" if provider_updated_at else ""
        if verification.status == UNVERIFIED:
            title = f"Unverified: {title}"[:200]
            note = (f"As reported by {source_label}{as_of}. Not verified against current inventory "
                    f"({verification.reason}); not actionable until confirmed.")
        elif verification.actionable:
            note = f"As reported by {source_label}{as_of}; {verification.reason}."
        else:
            note = f"As reported by {source_label}{as_of}; suppressed: {verification.reason}."
        description = f"{description} {note}".strip() if description else note
        return Finding(
            provider="azure",
            title=title,
            description=description[:800],
            source=source,
            provider_ref=provider_ref,
            provider_updated_at=provider_updated_at,
            verification=verification.status,
            verification_reason=verification.reason,
            verified_at=verification.checked_at,
            **fields,
        )

    # ── Virtual Machines ─────────────────────────────────────────────────

    def _collect_vms(self) -> list[Finding]:
        compute = ComputeManagementClient(self.credential, self.subscription_id)
        monitor = MonitorManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for vm in compute.virtual_machines.list_all(status_only="true"):
            findings.extend(self._check_vm(vm, compute, monitor))
        return findings

    def _check_vm(self, vm, compute, monitor) -> list[Finding]:
        findings: list[Finding] = []
        props = vm.properties
        statuses = (props.instance_view.statuses if props.instance_view else []) or []
        power_state = next((s.code for s in statuses if s.code and s.code.startswith("PowerState/")), "")

        if power_state == "PowerState/deallocated":
            waste = self._estimate_disk_waste(props)
            findings.append(
                Finding(
                    provider="azure",
                    category=Category.WASTE,
                    severity=Severity.MEDIUM,
                    service="VM",
                    resource_type="virtual_machine",
                    resource_id=vm.id or vm.name,
                    tags=_az_tags(vm),
                    title="Deallocated VM still paying for disk storage",
                    description="VM is deallocated but its managed disks continue to bill.",
                    remediation="Delete if no longer needed, or snapshot and remove the disks.",
                    estimated_monthly_waste_usd=waste,
                )
            )
        elif power_state == "PowerState/running":
            avg_cpu = self._avg_cpu_utilization(vm.id, monitor)
            if avg_cpu is not None and avg_cpu < 5.0:
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.WASTE,
                        severity=Severity.MEDIUM,
                        service="VM",
                        resource_type="virtual_machine",
                        resource_id=vm.id or vm.name,
                        tags=_az_tags(vm),
                        title=f"Underutilized VM ({avg_cpu:.1f}% avg CPU)",
                        description="Average CPU utilization over the last 7 days was under 5%.",
                        remediation="Downsize to a smaller VM size or consolidate workloads.",
                        estimated_monthly_waste_usd=0.0,
                    )
                )
        return findings

    @staticmethod
    def _estimate_disk_waste(vm_properties) -> float:
        storage = vm_properties.storage_profile
        if not storage:
            return 0.0
        total_gb = 0
        if storage.os_disk and storage.os_disk.disk_size_gb:
            total_gb += storage.os_disk.disk_size_gb
        for disk in storage.data_disks or []:
            if disk.disk_size_gb:
                total_gb += disk.disk_size_gb
        return round(total_gb * _DISK_GB_MONTHLY_RATE, 2)

    @staticmethod
    def _avg_cpu_utilization(resource_id: str, monitor) -> Optional[float]:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=7)
        response = monitor.metrics.list(
            resource_uri=resource_id,
            timespan=f"{start.isoformat()}/{end.isoformat()}",
            interval="P1D",
            metricnames="Percentage CPU",
            aggregation="Average",
        )
        points = []
        for metric in response.value or []:
            for series in metric.timeseries or []:
                for data in series.data or []:
                    if data.average is not None:
                        points.append(data.average)
        if not points:
            return None
        return sum(points) / len(points)

    # ── Unattached managed disks ─────────────────────────────────────────

    def _collect_unattached_disks(self) -> list[Finding]:
        compute = ComputeManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for disk in compute.disks.list():
            if disk.managed_by:
                continue
            size_gb = disk.properties.disk_size_gb if disk.properties else 0
            findings.append(
                Finding(
                    provider="azure",
                    category=Category.WASTE,
                    severity=Severity.MEDIUM,
                    service="DISK",
                    resource_type="managed_disk",
                    resource_id=disk.id or disk.name,
                    tags=_az_tags(disk),
                    title=f"Unattached managed disk ({size_gb} GB)",
                    description="This disk isn't attached to any VM.",
                    remediation="Delete it if no longer needed, or attach it.",
                    estimated_monthly_waste_usd=round((size_gb or 0) * _DISK_GB_MONTHLY_RATE, 2),
                )
            )
        return findings

    # ── Storage accounts ─────────────────────────────────────────────────

    def _collect_storage_accounts(self) -> list[Finding]:
        storage = StorageManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for account in storage.storage_accounts.list():
            resource_group = self._resource_group_from_id(account.id)
            if not resource_group:
                continue
            if not self._has_management_policy(storage, resource_group, account.name):
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.WASTE,
                        severity=Severity.LOW,
                        service="STORAGE",
                        resource_type="storage_account",
                        resource_id=account.id or account.name,
                        tags=_az_tags(account),
                        title="No lifecycle management policy",
                        description="This storage account has no policy to move cold data to a cheaper tier.",
                        remediation="Add a lifecycle management policy to transition old blobs to Cool/Archive.",
                    )
                )
        return findings

    # ── CIS Microsoft Azure Foundations Benchmark v3.0.0 — bespoke ARM checks ──
    #
    # These four checks are self-contained, Reader-scoped ARM API calls — no
    # dependency on Microsoft Defender for Cloud's Regulatory Compliance API,
    # which requires the subscription to be on Defender's paid standard
    # pricing tier (confirmed live: a 400 "no standard pricing bundle" error
    # on a subscription without it). Matches this codebase's own AWS provider
    # philosophy of self-contained checks that work for any customer at zero
    # extra cost. CIS control IDs are embedded in each finding's title so
    # compliance/cis_azure_mapping.py can match on them.

    def _collect_storage_secure_transfer(self) -> list[Finding]:
        """CIS 4.1 — 'Secure transfer required' must be enabled."""
        storage = StorageManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for account in storage.storage_accounts.list():
            props = account.properties
            if props and props.enable_https_traffic_only is False:
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        service="STORAGE",
                        resource_type="storage_account",
                        resource_id=account.id or account.name,
                        tags=_az_tags(account),
                        title="CIS 4.1: Secure transfer required is disabled",
                        description="This storage account allows unencrypted (HTTP) access to blobs, "
                        "files, queues, and tables, not just HTTPS.",
                        remediation="Enable 'Secure transfer required': "
                        "az storage account update --name <account> --https-only true",
                    )
                )
        return findings

    def _collect_storage_public_access(self) -> list[Finding]:
        """CIS 4.17 — 'Allow Blob Anonymous Access' must be disabled."""
        storage = StorageManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for account in storage.storage_accounts.list():
            props = account.properties
            if props and props.allow_blob_public_access:
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.SECURITY,
                        severity=Severity.HIGH,
                        service="STORAGE",
                        resource_type="storage_account",
                        resource_id=account.id or account.name,
                        tags=_az_tags(account),
                        title="CIS 4.17: Storage account allows Blob anonymous access",
                        description="This storage account permits anonymous (unauthenticated) "
                        "public read access to blob containers configured for it.",
                        remediation="Disable anonymous blob access: "
                        "az storage account update --name <account> --allow-blob-public-access false",
                    )
                )
        return findings

    _INTERNET_SOURCE_PREFIXES = {"*", "0.0.0.0/0", "internet", "any"}

    @classmethod
    def _rule_exposes_port(cls, rule, port: int) -> bool:
        props = rule.properties if hasattr(rule, "properties") else rule
        if not props or props.access != "Allow" or props.direction != "Inbound":
            return False

        sources = props.source_address_prefixes or (
            [props.source_address_prefix] if props.source_address_prefix else []
        )
        if not any((s or "").strip().lower() in cls._INTERNET_SOURCE_PREFIXES for s in sources):
            return False

        ranges = props.destination_port_ranges or (
            [props.destination_port_range] if props.destination_port_range else []
        )
        for port_range in ranges:
            if not port_range:
                continue
            port_range = port_range.strip()
            if port_range == "*":
                return True
            if "-" in port_range:
                lo, hi = port_range.split("-", 1)
                try:
                    if int(lo) <= port <= int(hi):
                        return True
                except ValueError:
                    continue
            else:
                try:
                    if int(port_range) == port:
                        return True
                except ValueError:
                    continue
        return False

    def _collect_nsg_open_management_ports(self) -> list[Finding]:
        """CIS 7.1 (RDP/3389) and 7.2 (SSH/22) — restrict management ports from the internet."""
        network = NetworkManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for nsg in network.network_security_groups.list_all():
            rules = nsg.security_rules or []
            for port, control_id, name in ((3389, "7.1", "RDP"), (22, "7.2", "SSH")):
                if any(self._rule_exposes_port(rule, port) for rule in rules):
                    findings.append(
                        Finding(
                            provider="azure",
                            category=Category.SECURITY,
                            severity=Severity.HIGH,
                            service="NETWORK",
                            resource_type="network_security_group",
                            resource_id=nsg.id or nsg.name,
                            tags=_az_tags(nsg),
                            title=f"CIS {control_id}: {name} access from the internet is not restricted",
                            description=f"This network security group has a rule allowing inbound "
                            f"{name} (port {port}) from any source on the internet.",
                            remediation=f"Restrict the rule's source to specific trusted IP ranges, "
                            f"or remove it and use Azure Bastion / a VPN for {name} access.",
                        )
                    )
        return findings

    @staticmethod
    def _resource_group_from_id(resource_id: Optional[str]) -> Optional[str]:
        if not resource_id:
            return None
        parts = resource_id.split("/")
        try:
            return parts[parts.index("resourceGroups") + 1]
        except (ValueError, IndexError):
            return None

    @staticmethod
    def _has_management_policy(storage, resource_group: str, account_name: str) -> bool:
        try:
            storage.management_policies.get(resource_group, account_name, "default")
            return True
        except ResourceNotFoundError:
            return False

    # ── Security Center ──────────────────────────────────────────────────

    def _collect_security_center(self) -> list[Finding]:
        """Defender for Cloud high-severity unhealthy assessments, each existence-verified like Advisor."""
        client = SecurityCenter(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for assessment in client.assessments.list(scope=self.scope):
            status = getattr(assessment.status, "code", None) if assessment.status else None
            severity = getattr(assessment.metadata, "severity", None) if assessment.metadata else None
            if status != "Unhealthy" or severity != "High":
                continue
            details = getattr(assessment, "resource_details", None)
            resource_id = target_resource_id(getattr(assessment, "id", None), getattr(details, "id", None))
            findings.append(
                self._passthrough_finding(
                    source="azure_defender",
                    source_label="Microsoft Defender for Cloud",
                    provider_ref=str(getattr(assessment, "name", None) or ""),
                    provider_updated_at=_iso(getattr(assessment.status, "status_change_date", None)
                                             or getattr(assessment.status, "first_evaluation_date", None)),
                    verification=self._verify(resource_id),
                    category=Category.SECURITY,
                    severity=Severity.HIGH,
                    service="SECURITY_CENTER",
                    resource_type="assessment",
                    resource_id=assessment.id or "unknown",
                    title=(getattr(assessment.metadata, "display_name", None) or "Security assessment")[:200],
                    description=(getattr(assessment.metadata, "description", None) or "")[:500],
                    remediation=getattr(assessment.metadata, "remediation_description", None)
                    or "See Microsoft Defender for Cloud for remediation steps.",
                )
            )
        return findings

    # ── Empty resource groups ────────────────────────────────────────────

    def _collect_empty_resource_groups(self) -> list[Finding]:
        client = ResourceManagementClient(self.credential, self.subscription_id)
        findings: list[Finding] = []

        for rg in client.resource_groups.list():
            resources = list(client.resources.list_by_resource_group(rg.name))
            if not resources:
                findings.append(
                    Finding(
                        provider="azure",
                        category=Category.WASTE,
                        severity=Severity.LOW,
                        service="RESOURCE_GROUP",
                        resource_type="resource_group",
                        resource_id=rg.id or rg.name,
                        tags=_az_tags(rg),
                        title="Empty resource group",
                        description="This resource group has no resources in it.",
                        remediation="Delete it if it's no longer needed.",
                    )
                )
        return findings
