"""Finding schema shared by every provider, plus summary aggregation."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Category(str, Enum):
    WASTE = "WASTE"
    SECURITY = "SECURITY"
    COMPLIANCE = "COMPLIANCE"


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    provider: str
    category: Category
    severity: Severity
    service: str
    resource_type: str
    resource_id: str
    title: str
    description: str
    remediation: str
    estimated_monthly_waste_usd: float = 0.0
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    detected_at: str = field(default_factory=_now_iso)
    # Resource tags, lower-cased, where the collector already had them in hand
    # (EC2, RDS, Azure resources). Used only by the scope-exclusion filter
    # (audit/scope.py) before sanitization; never written to the report,
    # because tag values can carry names or other identifying text.
    tags: dict = field(default_factory=dict, compare=False, repr=False)
    # Provenance. "native" = this collector read the live resource itself; "azure_advisor" /
    # "azure_defender" = a provider recommendation passed through (provider_ref = the recommendation
    # or assessment name, provider_updated_at = the provider's own timestamp for it).
    source: str = "native"
    provider_ref: str = ""
    provider_updated_at: str = ""
    # Live-state verification (audit/providers/azure_verify.py). "live_inventory" for native findings;
    # pass-through findings are "verified", "unverified", "suppressed_deleted" or "suppressed_state_changed".
    # Only "live_inventory" and "verified" are actionable.
    verification: str = "live_inventory"
    verification_reason: str = ""
    verified_at: str = ""

    def __post_init__(self):
        if self.estimated_monthly_waste_usd < 0:
            raise ValueError("estimated_monthly_waste_usd cannot be negative")

    @property
    def actionable(self) -> bool:
        return self.verification in ("live_inventory", "verified")

    @property
    def suppressed(self) -> bool:
        return self.verification.startswith("suppressed_")

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "provider": self.provider,
            "category": self.category.value,
            "severity": self.severity.value,
            "service": self.service,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "estimated_monthly_waste_usd": self.estimated_monthly_waste_usd,
            "detected_at": self.detected_at,
            "source": self.source,
            "provider_ref": self.provider_ref,
            "provider_updated_at": self.provider_updated_at,
            "verification": self.verification,
            "verification_reason": self.verification_reason,
            "verified_at": self.verified_at,
            "actionable": self.actionable,
        }


def with_tags(findings: list["Finding"], tags) -> list["Finding"]:
    """Attach a resource's tags to the findings raised for it.

    Accepts AWS ([{"Key": k, "Value": v}]) or Azure ({k: v}) shapes; anything
    else (None, a MagicMock in tests) leaves the findings untouched.
    """
    if isinstance(tags, dict):
        pairs = tags.items()
    elif isinstance(tags, list):
        pairs = [(t.get("Key"), t.get("Value")) for t in tags if isinstance(t, dict)]
    else:
        return findings
    normalized = {str(k).lower(): str(v if v is not None else "").lower() for k, v in pairs if k}
    for f in findings:
        f.tags = dict(normalized)
    return findings


def sort_by_priority(findings: list[Finding]) -> list[Finding]:
    """HIGH before MEDIUM before LOW; within a severity, highest dollar impact first."""
    return sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER[f.severity], -f.estimated_monthly_waste_usd),
    )


def summarize(findings: list[Finding]) -> dict:
    total_waste = sum(f.estimated_monthly_waste_usd for f in findings)
    return {
        "total_findings": len(findings),
        "high_severity": sum(1 for f in findings if f.severity == Severity.HIGH),
        "medium_severity": sum(1 for f in findings if f.severity == Severity.MEDIUM),
        "low_severity": sum(1 for f in findings if f.severity == Severity.LOW),
        "total_estimated_monthly_waste_usd": round(total_waste, 2),
        "total_estimated_annual_waste_usd": round(total_waste * 12, 2),
    }
