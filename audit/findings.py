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

    def __post_init__(self):
        if self.estimated_monthly_waste_usd < 0:
            raise ValueError("estimated_monthly_waste_usd cannot be negative")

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
        }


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
