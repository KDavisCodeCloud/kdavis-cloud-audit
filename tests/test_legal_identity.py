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


def _raw_pdf_report(tmp_path, title, monkeypatch):
    """Render the scan report with page compression OFF so page text is visible in the raw bytes."""
    from reportlab import rl_config

    from audit.findings import Category, Finding, Severity
    from audit.reporter import build_report, write_json_report, write_pdf_report

    monkeypatch.setattr(rl_config, "pageCompression", 0)
    findings = [
        Finding(
            provider="aws", category=Category.WASTE, severity=Severity.HIGH,
            service="EC2", resource_type="instance", resource_id="i-REDACTED",
            title=title, description="Stopped for 10 days.",
            remediation="Terminate it.", estimated_monthly_waste_usd=120.0,
        )
    ]
    report = build_report(findings, provider="aws", scan_duration_seconds=1.0)
    write_json_report(report, tmp_path / "r.json")
    write_pdf_report(report, findings, tmp_path / "r.pdf")
    return (tmp_path / "r.json").read_bytes(), (tmp_path / "r.pdf").read_bytes()


def test_rendered_report_never_names_wrong_entity(tmp_path, monkeypatch):
    js, pdf = _raw_pdf_report(tmp_path, "Stopped instance", monkeypatch)
    assert b"Stopped instance" in pdf  # page text is readable, so the check below can fail
    for banned in BANNED:
        assert banned.encode() not in js + pdf


def test_pdf_check_is_not_vacuous(tmp_path, monkeypatch):
    _, pdf = _raw_pdf_report(tmp_path, "THD Agentic Systems LLC", monkeypatch)
    assert b"THD Agentic Systems LLC" in pdf


def test_curated_report_names_no_wrong_entity(tmp_path):
    from tests.test_curated import META, _csv, _row

    from audit.curated import load_findings, render

    render(load_findings(_csv(tmp_path, [_row(1)])), META, tmp_path / "c.pdf", compress=False)
    raw = (tmp_path / "c.pdf").read_bytes()
    assert b"Finding 1" in raw and META["prepared_by"].encode() in raw
    for banned in BANNED:
        assert banned.encode() not in raw
