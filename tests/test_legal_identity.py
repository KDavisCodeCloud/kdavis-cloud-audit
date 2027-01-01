"""Regression guard: the legal entity is THD Business Solutions LLC.

THD Agentic Systems is a brand, not an LLC. Customer-facing text (LICENSE,
README, source and templates shipped to customers) must never name
"THD Agentic Systems LLC" or Stripe's verified legal name as our entity.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BANNED = ("THD Agentic Systems LLC", "Decoded Holdings")
TEXT_SUFFIXES = {".py", ".md", ".html", ".txt", ".json", ".yaml", ".yml", ".j2", ".jinja"}
SKIP_DIRS = {"tests", ".git", "node_modules", "__pycache__", ".venv", "venv"}


def _customer_facing_files():
    yield ROOT / "LICENSE"
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
            continue
        if SKIP_DIRS.intersection(path.relative_to(ROOT).parts):
            continue
        yield path


def test_license_names_the_legal_entity():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Licensor:              THD Business Solutions LLC" in text


def test_no_wrong_entity_name_in_customer_facing_files():
    offenders = []
    for path in _customer_facing_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for banned in BANNED:
            if banned in text:
                offenders.append(f"{path.relative_to(ROOT)}: {banned}")
    assert not offenders, offenders


def test_rendered_report_never_names_wrong_entity(tmp_path):
    from audit.findings import Category, Finding, Severity
    from audit.reporter import build_report, write_json_report, write_pdf_report

    findings = [
        Finding(
            provider="aws", category=Category.WASTE, severity=Severity.HIGH,
            service="EC2", resource_type="instance", resource_id="i-REDACTED",
            title="Stopped instance", description="Stopped for 10 days.",
            remediation="Terminate it.", estimated_monthly_waste_usd=120.0,
        )
    ]
    report = build_report(findings, provider="aws", scan_duration_seconds=1.0)
    write_json_report(report, tmp_path / "r.json")
    write_pdf_report(report, findings, tmp_path / "r.pdf")
    blob = (tmp_path / "r.json").read_bytes() + (tmp_path / "r.pdf").read_bytes()
    for banned in BANNED:
        assert banned.encode() not in blob
