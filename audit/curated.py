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
  branding = "none" (default: the existing product-styled page) | "thd" | "partner"
    thd      THD-delivered assessment: official THD Agentic Systems logo (pinned brand library file, sha256-checked),
             navy/copper palette, "THD Agentic Systems, a brand of THD Business Solutions LLC", support and website line.
    partner  Authorized white-label engagement: needs partner_name (optional partner_accent #rrggbb). No THD logo,
             name or colour is added, and the gate refuses any THD name in the report text (owner decision 2).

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
from reportlab.platypus import HRFlowable, Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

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

BRANDINGS = ("none", "thd", "partner")
# THD corporate identity (owner decisions 1 and 4, 2026-12-29; brand library 1.0.0). No "d/b/a" until the trade name is verified.
THD_BRAND_LINE = "THD Agentic Systems, a brand of THD Business Solutions LLC"   # legal entity (owner, 12/29)
THD_CONTACT = "support@thdagentic.com  ·  https://thdagentic.com"
THD_LOGO = Path(__file__).with_name("brand") / "thd-agentic-systems-horizontal-full@2x.png"
THD_LOGO_SHA256 = "83add4118c08ec6cde548eeb7d9fc600e1a0959e98cbd2b13209b6cb6d79c35a"
THD_LOGO_PX = (1200, 315)
# Strings that identify THD; a partner (white-label) report must contain none of them.
THD_MARKERS = ("THD", "thdagentic", "Agentic Systems", "Business Solutions LLC", "Decoded Holdings", "Cloud Decoded")
_ACCENT_RX = re.compile(r"^#[0-9a-fA-F]{6}$")

_THEMES = {
    # Existing product-styled dark page: unchanged.
    "none": dict(bg="#070910", card="#141a22", tile="#10151b", border="#1c222b", accent="#5a96ff", label="#f5a623",
                 text="#e8ebf0", muted="#8b96a3", sev={"Critical": "#e05d5d", "High": "#f5a623", "Medium": "#5a96ff",
                                                     "Low": "#3fd17a", "Info": "#8b96a3"}),
    # THD corporate: white page, navy text and accents, Copper Dark (#BF550B, 4.65:1 on white) for small copper text.
    "thd": dict(bg="#ffffff", card="#f4f6f9", tile="#ffffff", border="#d5dbe5", accent="#011940", label="#BF550B",
                text="#16202e", muted="#4a5568", rule="#DD7115",
                sev={"Critical": "#b42318", "High": "#b54708", "Medium": "#1d4ed8", "Low": "#067647", "Info": "#4a5568"}),
    # Partner white-label: neutral light page; the accent is the partner's.
    "partner": dict(bg="#ffffff", card="#f5f6f8", tile="#ffffff", border="#d6d9de", accent="#1f2937", label="#8a5a00",
                    text="#1f2937", muted="#4b5563",
                    sev={"Critical": "#b42318", "High": "#b54708", "Medium": "#1d4ed8", "Low": "#067647", "Info": "#4b5563"}),
}


class _Theme:
    def __init__(self, branding: str, accent: str | None = None):
        t = dict(_THEMES[branding])
        if accent:
            t["accent"] = accent
        c = {k: colors.HexColor(v) for k, v in t.items() if isinstance(v, str)}
        self.branding, self.c = branding, c
        self.sev = {k: colors.HexColor(v) for k, v in t["sev"].items()}
        self.h1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=c["accent"], spaceAfter=6)
        self.h2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14, leading=18,
                                 textColor=c["text"] if branding == "none" else c["accent"], spaceBefore=10, spaceAfter=6)
        self.h3 = ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=c["text"], spaceAfter=2)
        self.body = ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13, textColor=c["text"])
        self.small = ParagraphStyle("small", fontName="Helvetica", fontSize=8.5, leading=11, textColor=c["muted"])
        self.mono = ParagraphStyle("mono", fontName="Courier", fontSize=8.5, leading=11, textColor=c["text"])


_DEFAULT = _Theme("none")
_BODY = _DEFAULT.body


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
    branding = meta.get("branding", "none")
    if branding not in BRANDINGS:
        raise QAGateError(f"branding must be one of {BRANDINGS}, got {branding!r}")
    if branding == "partner":
        if not str(meta.get("partner_name", "")).strip():
            raise QAGateError("partner branding needs partner_name")
        if meta.get("partner_accent") and not _ACCENT_RX.match(str(meta["partner_accent"])):
            raise QAGateError("partner_accent must be a #rrggbb colour")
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
    if branding == "partner":
        shown = texts + [str(meta.get(k, "")) for k in ("customer", "prepared_by", "partner_name", "report_id")]
        leaks = sorted({m for m in THD_MARKERS for t in shown if m.lower() in t.lower()})
        if leaks:
            raise QAGateError("white-label report names THD (" + ", ".join(leaks) + "); remove it from the inputs")
    counts = {s: sum(1 for f in included if f.severity == s) for s in SEVERITIES}
    return {
        "mode": "DRAFT" if draft else "FINAL",
        "branding": branding,
        "included": len(included),
        "rejected": [f.id for f in findings if f.qa_status == "rejected"],
        "pending": pending,
        "severity_counts": counts,
        "banned_claims": 0,
    }


def _p(text: str, style=None) -> Paragraph:
    style = style or _BODY
    return Paragraph(escape(text or "").replace("\n", "<br/>"), style)


def _bullets(items, style=None) -> list:
    return [_p(f"• {x}", style) for x in items or []]


def _thd_logo_path() -> str:
    if hashlib.sha256(THD_LOGO.read_bytes()).hexdigest() != THD_LOGO_SHA256:
        raise QAGateError(f"{THD_LOGO.name} does not match the pinned brand library sha256; re-copy it from the library")
    return str(THD_LOGO)


def _footer(label: str, report_id: str, mode: str, theme: _Theme = _DEFAULT):
    c = theme.c

    def draw(canvas, doc):
        canvas.saveState()
        w, h = doc.pagesize
        canvas.setFillColor(c["bg"])
        canvas.rect(0, 0, w, h, fill=1, stroke=0)
        canvas.setFillColor(c["label"] if mode == "DRAFT" else c["muted"])
        canvas.setFont("Helvetica-Bold" if mode == "DRAFT" else "Helvetica", 8)
        text = f"{label}  ·  {report_id}  ·  {mode}  ·  page {doc.page}"
        canvas.drawString(0.75 * inch, 0.45 * inch, text[:150])
        if theme.branding == "thd":
            canvas.setFillColor(c["accent"]); canvas.setFont("Helvetica", 7)
            canvas.drawString(0.75 * inch, 0.30 * inch, f"{THD_BRAND_LINE}  ·  {THD_CONTACT}")
        canvas.restoreState()
    return draw


def _severity_table(counts: dict, theme: _Theme = _DEFAULT) -> Table:
    rows = [["Severity", "Count"]] + [[s, str(counts[s])] for s in SEVERITIES]
    c = theme.c
    t = Table(rows, colWidths=[1.6 * inch, 1.0 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), c["accent"]), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("TEXTCOLOR", (0, 1), (-1, -1), c["text"]), ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9), ("GRID", (0, 0), (-1, -1), 0.5, c["border"]),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [c["tile"], c["card"]]),
    ]))
    return t


def _finding_block(f: CuratedFinding, theme: _Theme = _DEFAULT) -> KeepTogether:
    T = theme
    sev = ParagraphStyle("sev", parent=T.h3, textColor=T.sev[f.severity])
    head = f"{f.id} · {f.severity}" + (f" · {f.area}" if f.area else "") + (f" · effort {f.effort}" if f.effort else "")
    rows = [[_p("Evidence", T.small), _p(f.evidence, T.mono)]]
    if f.impact:
        rows.append([_p("Impact", T.small), _p(f.impact, T.body)])
    rows.append([_p("Recommendation", T.small), _p(f.recommendation, T.body)])
    if f.verification:
        rows.append([_p("Verification", T.small), _p(f.verification, T.body)])
    t = Table(rows, colWidths=[1.15 * inch, 5.75 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), T.c["card"]), ("GRID", (0, 0), (-1, -1), 0.5, T.c["border"]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return KeepTogether([_p(head, sev), _p(f.title, T.h3), t, Spacer(1, 0.14 * inch)])


def _masthead(meta: dict, T: _Theme) -> list:
    if T.branding == "thd":
        w = 2.9 * inch                      # 74 mm: above the 70 mm print minimum for the lockup with the service line
        logo = Image(_thd_logo_path(), width=w, height=w * THD_LOGO_PX[1] / THD_LOGO_PX[0], hAlign="LEFT")
        logo.hAlign = "LEFT"
        return [logo, Spacer(1, 0.2 * inch), _p(THD_BRAND_LINE + "  ·  " + THD_CONTACT, T.small),
                HRFlowable(width="100%", thickness=1.6, color=T.c["accent"], spaceBefore=4, spaceAfter=1),
                HRFlowable(width="100%", thickness=0.8, color=T.c["rule"], spaceBefore=0, spaceAfter=8)]
    if T.branding == "partner":
        return [_p(str(meta["partner_name"]), ParagraphStyle("partner", parent=T.h2, textColor=T.c["accent"], spaceBefore=0)),
                HRFlowable(width="100%", thickness=1, color=T.c["accent"], spaceBefore=2, spaceAfter=8)]
    return []


def render(findings: list[CuratedFinding], meta: dict, out: Path, draft: bool = False, compress: bool = True) -> dict:
    gate = qa_gate(findings, meta, draft)
    T = _Theme(gate["branding"], meta.get("partner_accent") if gate["branding"] == "partner" else None)
    included = sorted((f for f in findings if f.qa_status != "rejected"), key=lambda f: (_SEV_RANK[f.severity], f.id))
    out.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(out), pagesize=LETTER, topMargin=0.7 * inch, bottomMargin=0.8 * inch,
                            leftMargin=0.75 * inch, rightMargin=0.75 * inch,
                            title=str(meta["title"]), author=str(meta.get("prepared_by", "")),
                            pageCompression=1 if compress else 0)
    story = _masthead(meta, T) + [
             _p(meta["title"], T.h1),
             _p(f"Prepared for {meta['customer']} · {meta.get('date', '')} · version {meta.get('version', '1.0')}"
                f" · {meta.get('prepared_by', '')}", T.small),
             _p(meta["label"], ParagraphStyle("label", parent=T.h3, textColor=T.c["label"])),
             Spacer(1, 0.12 * inch), _p("Executive summary", T.h2)]
    if meta.get("summary"):
        story.append(_p(meta["summary"], T.body))
        story.append(Spacer(1, 0.1 * inch))
    story += [_severity_table(gate["severity_counts"], T), Spacer(1, 0.1 * inch),
              _p(f"{gate['included']} findings in this report, each validated by a human reviewer against its evidence."
                 if gate["mode"] == "FINAL" else
                 f"DRAFT: {len(gate['pending'])} of {gate['included']} findings are not yet QA-reviewed.", T.small)]
    for key, heading in (("scope", "Scope reviewed"), ("not_reviewed", "Not reviewed"),
                         ("exclusions", "Exclusions"), ("assumptions", "Assumptions and data freshness")):
        if meta.get(key):
            story.append(_p(heading, T.h2))
            story += _bullets(meta[key], T.body)
    story.append(_p("Findings", T.h2))
    story += [_finding_block(f, T) for f in included]
    if meta.get("roadmap"):
        story.append(_p("Roadmap", T.h2))
        for phase in meta["roadmap"]:
            story.append(_p(phase.get("phase", ""), T.h3))
            story += _bullets(phase.get("items"), T.body)
    story.append(_p("Quality review", T.h2))
    story.append(_p(f"Mode {gate['mode']}. Included {gate['included']}; rejected as false positive or out of scope: "
                    f"{', '.join(gate['rejected']) or 'none'}; pending: {', '.join(gate['pending']) or 'none'}.", T.small))
    draw = _footer(str(meta["label"]), str(meta["report_id"]), gate["mode"], T)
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
