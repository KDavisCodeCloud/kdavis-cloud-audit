"""Generates findings.json and findings_report.pdf from a list of Findings.

PDF styling follows the Cloud Decoded design system: dark background
(#070910), blue primary (#5a96ff), amber for HIGH severity (#f5a623), green
for LOW/healthy (#3fd17a). Space Grotesk / IBM Plex Sans / JetBrains Mono
aren't bundled as font files in this environment, so headings use
Helvetica-Bold and resource/data values use Courier as the closest
built-in substitutes — swap in real TTFs via reportlab.pdfbase.pdfmetrics
if/when those font files are added to the repo.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from audit.findings import Finding, Severity, sort_by_priority, summarize

BACKGROUND = colors.HexColor("#070910")
BLUE = colors.HexColor("#5a96ff")
AMBER = colors.HexColor("#f5a623")
GREEN = colors.HexColor("#3fd17a")
TEXT_LIGHT = colors.HexColor("#e8ebf0")

_SEVERITY_COLOR = {
    Severity.HIGH: AMBER,
    Severity.MEDIUM: BLUE,
    Severity.LOW: GREEN,
}

_TITLE_STYLE = ParagraphStyle("Title", fontName="Helvetica-Bold", fontSize=28, textColor=BLUE, spaceAfter=6)
_HEADING_STYLE = ParagraphStyle("Heading", fontName="Helvetica-Bold", fontSize=16, textColor=TEXT_LIGHT, spaceAfter=10)
_BODY_STYLE = ParagraphStyle("Body", fontName="Helvetica", fontSize=10, textColor=TEXT_LIGHT, leading=14)
_MONO_STYLE = ParagraphStyle("Mono", fontName="Courier", fontSize=9, textColor=TEXT_LIGHT, leading=12)
_BIG_NUMBER_STYLE = ParagraphStyle("BigNumber", fontName="Helvetica-Bold", fontSize=36, textColor=AMBER, spaceAfter=4)


def build_report(findings: list[Finding], provider: str, scan_duration_seconds: float) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "provider": provider,
        "scan_duration_seconds": round(scan_duration_seconds, 2),
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in sort_by_priority(findings)],
    }


def write_json_report(report: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2))


def _on_page(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(BACKGROUND)
    canvas.rect(0, 0, doc.pagesize[0], doc.pagesize[1], fill=1, stroke=0)
    canvas.restoreState()


def write_pdf_report(report: dict, findings: list[Finding], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sorted_findings = sort_by_priority(findings)
    summary = report["summary"]

    doc = SimpleDocTemplate(str(path), pagesize=LETTER, topMargin=0.75 * inch, bottomMargin=0.75 * inch)
    story = []

    # ── Page 1: Executive summary ───────────────────────────────────────
    story.append(Paragraph("Cloud Audit — Executive Summary", _TITLE_STYLE))
    story.append(Paragraph(f"Provider: {report['provider'].upper()} · Generated: {report['generated_at']}", _BODY_STYLE))
    story.append(Spacer(1, 0.3 * inch))
    story.append(Paragraph(f"${summary['total_estimated_monthly_waste_usd']:,.2f} / month", _BIG_NUMBER_STYLE))
    story.append(Paragraph("Total estimated waste found", _BODY_STYLE))
    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph(f"${summary['total_estimated_annual_waste_usd']:,.2f} / year", ParagraphStyle(
        "AnnualNumber", fontName="Helvetica-Bold", fontSize=20, textColor=BLUE, spaceAfter=4)))
    story.append(Spacer(1, 0.3 * inch))

    severity_table = Table(
        [
            ["Severity", "Count"],
            ["HIGH", str(summary["high_severity"])],
            ["MEDIUM", str(summary["medium_severity"])],
            ["LOW", str(summary["low_severity"])],
        ],
        colWidths=[2 * inch, 1.5 * inch],
    )
    severity_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), BLUE),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("TEXTCOLOR", (0, 1), (-1, -1), TEXT_LIGHT),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#1c222b")),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#141a22")),
                ("BACKGROUND", (0, 2), (-1, 2), colors.HexColor("#141a22")),
                ("BACKGROUND", (0, 3), (-1, 3), colors.HexColor("#141a22")),
            ]
        )
    )
    story.append(severity_table)
    story.append(PageBreak())

    # ── Findings detail ──────────────────────────────────────────────────
    story.append(Paragraph("Findings", _HEADING_STYLE))
    rows = [["Severity", "Service", "Title", "Monthly Impact", "Remediation"]]
    for f in sorted_findings:
        rows.append(
            [
                Paragraph(f.severity.value, ParagraphStyle("sev", fontName="Helvetica-Bold", fontSize=9, textColor=_SEVERITY_COLOR[f.severity])),
                Paragraph(f.service, _MONO_STYLE),
                Paragraph(f.title, _BODY_STYLE),
                f"${f.estimated_monthly_waste_usd:,.2f}",
                Paragraph(f.remediation, _BODY_STYLE),
            ]
        )
    findings_table = Table(rows, colWidths=[0.7 * inch, 0.9 * inch, 1.8 * inch, 1 * inch, 2.1 * inch], repeatRows=1)
    findings_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), BLUE),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#1c222b")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#10151b"), colors.HexColor("#141a22")]),
            ]
        )
    )
    story.append(findings_table)
    story.append(PageBreak())

    # ── Remediation priority list ────────────────────────────────────────
    story.append(Paragraph("Remediation Priority List", _HEADING_STYLE))
    top_10 = sorted_findings[:10]
    for i, f in enumerate(top_10, start=1):
        story.append(
            Paragraph(
                f"{i}. [{f.severity.value}] {f.title} — {f.service} "
                f"(${f.estimated_monthly_waste_usd:,.2f}/mo). {f.remediation}",
                _BODY_STYLE,
            )
        )
        story.append(Spacer(1, 0.08 * inch))

    doc.build(story, onFirstPage=_on_page, onLaterPages=_on_page)
