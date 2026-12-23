"""Curated report renderer: human-validated findings CSV + report metadata -> PDF.

The raw AUDITCLI PDF (reporter.py) lists every automated finding. A customer
deliverable must contain only findings a human has validated, in the
package's report structure. Until this module existed that PDF was built by
hand for each engagement (2026-12-21 rehearsal, risk R2-4).

Usage:
  python -m audit.curated --findings curated.csv --meta report.json --out report.pdf [--draft]

findings CSV (one row per finding; header names are case-insensitive):
  required  id, severity, title, evidence, recommendation (alias: next_step, fix)
  QA        qa_status = validated | rejected | pending   (alias: validation)
  optional  area, impact, verification, effort, qa_note
meta JSON: report_id, title, customer, label, prepared_by, version, date,
  summary, scope [..], not_reviewed [..], exclusions [..], assumptions [..],
  roadmap [{"phase": str, "items": [str]}]  (all lists optional)

QA gate (refuses to render, exit 1, and says why):
  - a FINAL render with any finding still pending (use --draft for review copies)
  - a missing required field, an unknown severity or a duplicate id
  - a banned claim in any text (insurance, attorney approval, certification,
    guaranteed outcome) -- the package QA checklist forbids these
Rejected findings are left out of the body and listed by id in the QA appendix.
The label (for example "Internal rehearsal - not a customer result") is printed
in the footer of every page. A sidecar <out>.qa.json records counts, input
hashes and the gate result so a later re-render can be compared.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_QA_VALUES = {"validated", "rejected", "pending"}
_ALIASES = {"next_step": "recommendation", "fix": "recommendation", "validation": "qa_status"}
_REQUIRED = ("id", "severity", "title", "evidence", "recommendation")

# Phrases the package QA checklist forbids in any deliverable. Matched as whole
# words, case-insensitive. Negated uses ("no guaranteed outcome") are allowed
# only through the explicit allow-list below, so a new sentence is never
# waved through by accident.
_BANNED = [
    (re.compile(r"\binsur(ed|ance)\b", re.I), "insurance claim"),
    (re.compile(r"\battorney[- ](approved|reviewed)\b", re.I), "attorney approval claim"),
    (re.compile(r"\b(certified|certification|compliant with)\b", re.I), "certification claim"),
    (re.compile(r"\bguarantee(d|s)?\b", re.I), "guaranteed outcome claim"),
]
_ALLOWED = [
    # A negated clause ("no guaranteed outcome", "not a certification",
    # "No pentest, certification or SOC") states an exclusion, not a claim.
    re.compile(r"\b(no|not|never|without)\b[^.;]*?\b(certification|certified|guarantee[ds]?|guaranteed|insurance|insured)\b", re.I),
]

BACKGROUND = colors.HexColor("#070910")
CARD = colors.HexColor("#141a22")
TILE = colors.HexColor("#10151b")
BORDER = colors.HexColor("#1c222b")
BLUE = colors.HexColor("#5a96ff")
AMBER = colors.HexColor("#f5a623")
GREEN = colors.HexColor("#3fd17a")
TEXT = colors.HexColor("#e8ebf0")
MUTED = colors.HexColor("#8b96a3")
_SEV_COLOR = {"Critical": colors.HexColor("#e05d5d"), "High": AMBER, "Medium": BLUE, "Low": GREEN, "Info": MUTED}

_H1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=BLUE, spaceAfter=6)
_H2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=TEXT, spaceBefore=10, spaceAfter=6)
_H3 = ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=TEXT, spaceAfter=2)
_BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13, textColor=TEXT)
_SMALL = ParagraphStyle("small", fontName="Helvetica", fontSize=8.5, leading=11, textColor=MUTED)
_MONO = ParagraphStyle("mono", fontName="Courier", fontSize=8.5, leading=11, textColor=TEXT)


class QAGateError(ValueError):
    """The input does not pass the report QA gate; nothing is rendered."""


@dataclass
class CuratedFinding:
    id: str
    severity: str
    title: str
    evidence: str
    recommendation: str
    qa_status: str
    area: str = ""
    impact: str = ""
    verification: str = ""
    effort: str = ""
    qa_note: str = ""


def _norm_header(name: str) -> str:
    key = (name or "").strip().lower()
    return _ALIASES.get(key, key)


def _norm_severity(value: str) -> str:
    v = (value or "").strip().capitalize()
    if v in ("Informational", "Information"):
        v = "Info"
    return v


def load_findings(path: Path) -> list[CuratedFinding]:
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = [{_norm_header(k): (v or "").strip() for k, v in row.items() if k} for row in reader]
    errors, out, seen = [], [], set()
    for n, row in enumerate(rows, start=2):
        missing = [k for k in _REQUIRED if not row.get(k)]
        if missing:
            errors.append(f"row {n}: missing {', '.join(missing)}")
            continue
        sev = _norm_severity(row["severity"])
        if sev not in _SEV_RANK:
            errors.append(f"row {n} ({row['id']}): unknown severity {row['severity']!r}")
        qa = (row.get("qa_status") or "pending").lower()
        if qa not in _QA_VALUES:
            errors.append(f"row {n} ({row['id']}): qa_status must be validated/rejected/pending, got {qa!r}")
        if row["id"] in seen:
            errors.append(f"row {n}: duplicate id {row['id']}")
        seen.add(row["id"])
        out.append(CuratedFinding(
            id=row["id"], severity=sev, title=row["title"], evidence=row["evidence"],
            recommendation=row["recommendation"], qa_status=qa, area=row.get("area", ""),
            impact=row.get("impact", ""), verification=row.get("verification", ""),
            effort=row.get("effort", ""), qa_note=row.get("qa_note", ""),
        ))
    if errors:
        raise QAGateError("; ".join(errors))
    return out


def banned_claims(texts: list[str]) -> list[str]:
    hits = []
    for text in texts:
        cleaned = text
        for allow in _ALLOWED:
            cleaned = allow.sub(" ", cleaned)
        for rx, why in _BANNED:
            m = rx.search(cleaned)
            if m:
                hits.append(f"{why}: {m.group(0)!r} in {text[:80]!r}")
    return hits


def _meta_texts(meta: dict) -> list[str]:
    texts = [str(meta.get(k, "")) for k in ("title", "summary", "label")]
    for k in ("scope", "not_reviewed", "exclusions", "assumptions"):
        texts += [str(x) for x in meta.get(k) or []]
    for phase in meta.get("roadmap") or []:
        texts.append(str(phase.get("phase", "")))
        texts += [str(x) for x in phase.get("items") or []]
    return texts


def qa_gate(findings: list[CuratedFinding], meta: dict, draft: bool) -> dict:
    for key in ("report_id", "title", "customer", "label"):
        if not str(meta.get(key, "")).strip():
            raise QAGateError(f"meta is missing {key}")
    pending = [f.id for f in findings if f.qa_status == "pending"]
    if pending and not draft:
        raise QAGateError(f"FINAL render refused: {len(pending)} finding(s) not QA-reviewed: {', '.join(pending)}")
    included = [f for f in findings if f.qa_status != "rejected"]
    texts = _meta_texts(meta)
    for f in included:
        texts += [f.title, f.evidence, f.recommendation, f.impact, f.verification]
    hits = banned_claims(texts)
    if hits:
        raise QAGateError("banned claim(s): " + " | ".join(hits))
    counts = {s: sum(1 for f in included if f.severity == s) for s in SEVERITIES}
    return {
        "mode": "DRAFT" if draft else "FINAL",
        "included": len(included),
        "rejected": [f.id for f in findings if f.qa_status == "rejected"],
        "pending": pending,
        "severity_counts": counts,
        "banned_claims": 0,
    }


def _p(text: str, style=_BODY) -> Paragraph:
    return Paragraph(escape(text or "").replace("\n", "<br/>"), style)


def _bullets(items) -> list:
    return [_p(f"• {x}") for x in items or []]


def _footer(label: str, report_id: str, mode: str):
    def draw(canvas, doc):
        canvas.saveState()
        w, h = doc.pagesize
        canvas.setFillColor(BACKGROUND)
        canvas.rect(0, 0, w, h, fill=1, stroke=0)
        canvas.setFillColor(AMBER if mode == "DRAFT" else MUTED)
        canvas.setFont("Helvetica-Bold" if mode == "DRAFT" else "Helvetica", 8)
        text = f"{label}  ·  {report_id}  ·  {mode}  ·  page {doc.page}"
        canvas.drawString(0.75 * inch, 0.45 * inch, text[:150])
        canvas.restoreState()
    return draw


def _severity_table(counts: dict) -> Table:
    rows = [["Severity", "Count"]] + [[s, str(counts[s])] for s in SEVERITIES]
    t = Table(rows, colWidths=[1.6 * inch, 1.0 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BLUE), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("TEXTCOLOR", (0, 1), (-1, -1), TEXT), ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9), ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [TILE, CARD]),
    ]))
    return t


def _finding_block(f: CuratedFinding) -> KeepTogether:
    sev = ParagraphStyle("sev", parent=_H3, textColor=_SEV_COLOR[f.severity])
    head = f"{f.id} · {f.severity}" + (f" · {f.area}" if f.area else "") + (f" · effort {f.effort}" if f.effort else "")
    rows = [[_p("Evidence", _SMALL), _p(f.evidence, _MONO)]]
    if f.impact:
        rows.append([_p("Impact", _SMALL), _p(f.impact)])
    rows.append([_p("Recommendation", _SMALL), _p(f.recommendation)])
    if f.verification:
        rows.append([_p("Verification", _SMALL), _p(f.verification)])
    t = Table(rows, colWidths=[1.15 * inch, 5.75 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), CARD), ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return KeepTogether([_p(head, sev), _p(f.title, _H3), t, Spacer(1, 0.14 * inch)])


def render(findings: list[CuratedFinding], meta: dict, out: Path, draft: bool = False, compress: bool = True) -> dict:
    gate = qa_gate(findings, meta, draft)
    included = sorted((f for f in findings if f.qa_status != "rejected"), key=lambda f: (_SEV_RANK[f.severity], f.id))
    out.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(out), pagesize=LETTER, topMargin=0.7 * inch, bottomMargin=0.8 * inch,
                            leftMargin=0.75 * inch, rightMargin=0.75 * inch,
                            title=str(meta["title"]), author=str(meta.get("prepared_by", "")),
                            pageCompression=1 if compress else 0)
    story = [_p(meta["title"], _H1),
             _p(f"Prepared for {meta['customer']} · {meta.get('date', '')} · version {meta.get('version', '1.0')}"
                f" · {meta.get('prepared_by', '')}", _SMALL),
             _p(meta["label"], ParagraphStyle("label", parent=_H3, textColor=AMBER)),
             Spacer(1, 0.12 * inch), _p("Executive summary", _H2)]
    if meta.get("summary"):
        story.append(_p(meta["summary"]))
        story.append(Spacer(1, 0.1 * inch))
    story += [_severity_table(gate["severity_counts"]), Spacer(1, 0.1 * inch),
              _p(f"{gate['included']} findings in this report, each validated by a human reviewer against its evidence."
                 if gate["mode"] == "FINAL" else
                 f"DRAFT: {len(gate['pending'])} of {gate['included']} findings are not yet QA-reviewed.", _SMALL)]
    for key, heading in (("scope", "Scope reviewed"), ("not_reviewed", "Not reviewed"),
                         ("exclusions", "Exclusions"), ("assumptions", "Assumptions and data freshness")):
        if meta.get(key):
            story.append(_p(heading, _H2))
            story += _bullets(meta[key])
    story.append(_p("Findings", _H2))
    story += [_finding_block(f) for f in included]
    if meta.get("roadmap"):
        story.append(_p("Roadmap", _H2))
        for phase in meta["roadmap"]:
            story.append(_p(phase.get("phase", ""), _H3))
            story += _bullets(phase.get("items"))
    story.append(_p("Quality review", _H2))
    story.append(_p(f"Mode {gate['mode']}. Included {gate['included']}; rejected as false positive or out of scope: "
                    f"{', '.join(gate['rejected']) or 'none'}; pending: {', '.join(gate['pending']) or 'none'}.", _SMALL))
    draw = _footer(str(meta["label"]), str(meta["report_id"]), gate["mode"])
    doc.build(story, onFirstPage=draw, onLaterPages=draw)
    gate["pages"] = doc.page
    return gate


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m audit.curated", description="Render a curated, QA-gated findings report")
    ap.add_argument("--findings", required=True, type=Path)
    ap.add_argument("--meta", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--draft", action="store_true", help="allow pending findings; every page says DRAFT")
    args = ap.parse_args(argv)
    try:
        meta = json.loads(args.meta.read_text(encoding="utf-8"))
        findings = load_findings(args.findings)
        gate = render(findings, meta, args.out, draft=args.draft)
    except QAGateError as exc:
        print(f"QA gate FAILED, nothing rendered: {exc}", file=sys.stderr)
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Cannot read inputs: {exc}", file=sys.stderr)
        return 2
    record = dict(gate, rendered_at=datetime.now(timezone.utc).isoformat(), output=str(args.out),
                  inputs={"findings_sha256": _sha256(args.findings), "meta_sha256": _sha256(args.meta)},
                  output_sha256=_sha256(args.out))
    Path(str(args.out) + ".qa.json").write_text(json.dumps(record, indent=2))
    print(f"{gate['mode']} report written: {args.out} ({gate['included']} findings, severity {gate['severity_counts']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
