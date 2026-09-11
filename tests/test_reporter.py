import json
from pathlib import Path

from audit.findings import Category, Finding, Severity
from audit.reporter import build_report, write_json_report, write_pdf_report


def _findings() -> list[Finding]:
    return [
        Finding(
            provider="aws",
            category=Category.WASTE,
            severity=Severity.HIGH,
            service="EC2",
            resource_type="instance",
            resource_id="i-REDACTED",
            title="Stopped instance",
            description="Stopped for 10 days.",
            remediation="Terminate it.",
            estimated_monthly_waste_usd=120.0,
        ),
        Finding(
            provider="aws",
            category=Category.SECURITY,
            severity=Severity.LOW,
            service="IAM",
            resource_type="user",
            resource_id="jdoe",
            title="No MFA",
            description="User has no MFA.",
            remediation="Require MFA.",
        ),
    ]


class TestBuildReport:
    def test_shape_matches_schema(self):
        report = build_report(_findings(), provider="aws", scan_duration_seconds=12.345)
        assert report["provider"] == "aws"
        assert report["scan_duration_seconds"] == 12.35
        assert "generated_at" in report
        assert report["summary"]["total_findings"] == 2
        assert len(report["findings"]) == 2

    def test_findings_sorted_high_first(self):
        report = build_report(_findings(), provider="aws", scan_duration_seconds=1)
        assert report["findings"][0]["severity"] == "HIGH"


class TestWriteJsonReport:
    def test_writes_valid_json(self, tmp_path):
        report = build_report(_findings(), provider="aws", scan_duration_seconds=1)
        out = tmp_path / "nested" / "findings.json"
        write_json_report(report, out)
        assert out.exists()
        loaded = json.loads(out.read_text())
        assert loaded["provider"] == "aws"


class TestWritePdfReport:
    def test_writes_a_non_empty_pdf(self, tmp_path):
        report = build_report(_findings(), provider="aws", scan_duration_seconds=1)
        out = tmp_path / "findings_report.pdf"
        write_pdf_report(report, _findings(), out)
        assert out.exists()
        assert out.stat().st_size > 1000
        assert out.read_bytes().startswith(b"%PDF")

    def test_handles_empty_findings_list(self, tmp_path):
        report = build_report([], provider="aws", scan_duration_seconds=1)
        out = tmp_path / "empty_report.pdf"
        write_pdf_report(report, [], out)
        assert out.exists()
