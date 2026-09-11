import pytest

from audit.findings import Category, Finding, Severity, sort_by_priority, summarize


def _finding(**overrides) -> Finding:
    defaults = dict(
        provider="aws",
        category=Category.WASTE,
        severity=Severity.MEDIUM,
        service="EC2",
        resource_type="instance",
        resource_id="i-REDACTED",
        title="Idle instance",
        description="Stopped for 10 days.",
        remediation="Terminate or resize.",
        estimated_monthly_waste_usd=42.50,
    )
    defaults.update(overrides)
    return Finding(**defaults)


class TestFinding:
    def test_generates_id_and_timestamp(self):
        f = _finding()
        assert f.finding_id
        assert f.detected_at

    def test_two_findings_get_different_ids(self):
        assert _finding().finding_id != _finding().finding_id

    def test_negative_waste_rejected(self):
        with pytest.raises(ValueError):
            _finding(estimated_monthly_waste_usd=-1)

    def test_to_dict_serializes_enums_as_plain_strings(self):
        d = _finding().to_dict()
        assert d["category"] == "WASTE"
        assert d["severity"] == "MEDIUM"
        assert isinstance(d["estimated_monthly_waste_usd"], float)


class TestSortByPriority:
    def test_high_before_medium_before_low(self):
        low = _finding(severity=Severity.LOW)
        high = _finding(severity=Severity.HIGH)
        medium = _finding(severity=Severity.MEDIUM)
        result = sort_by_priority([low, medium, high])
        assert [f.severity for f in result] == [Severity.HIGH, Severity.MEDIUM, Severity.LOW]

    def test_within_severity_highest_dollar_first(self):
        cheap = _finding(severity=Severity.HIGH, estimated_monthly_waste_usd=10)
        expensive = _finding(severity=Severity.HIGH, estimated_monthly_waste_usd=500)
        result = sort_by_priority([cheap, expensive])
        assert result[0] is expensive


class TestSummarize:
    def test_empty_list(self):
        s = summarize([])
        assert s["total_findings"] == 0
        assert s["total_estimated_monthly_waste_usd"] == 0

    def test_counts_and_totals(self):
        findings = [
            _finding(severity=Severity.HIGH, estimated_monthly_waste_usd=100),
            _finding(severity=Severity.HIGH, estimated_monthly_waste_usd=50),
            _finding(severity=Severity.LOW, estimated_monthly_waste_usd=0, category=Category.SECURITY),
        ]
        s = summarize(findings)
        assert s["total_findings"] == 3
        assert s["high_severity"] == 2
        assert s["low_severity"] == 1
        assert s["medium_severity"] == 0
        assert s["total_estimated_monthly_waste_usd"] == 150
        assert s["total_estimated_annual_waste_usd"] == 1800
