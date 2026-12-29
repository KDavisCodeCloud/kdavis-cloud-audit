import csv
import json

import pytest

from audit.curated import QAGateError, banned_claims, load_findings, main, render

LABEL = "Internal rehearsal - not a customer result"
META = {"report_id": "REH-TEST-1", "title": "Cloud infrastructure assessment", "customer": "Synthetic Customer SC01",
        "label": LABEL, "prepared_by": "THD Agentic Systems", "version": "1.0", "date": "2026-12-23",
        "summary": "Two findings.", "scope": ["1 AWS account"], "exclusions": ["No pentest, certification or SOC work"],
        "roadmap": [{"phase": "30 days", "items": ["Create a CloudTrail trail"]}]}
FIELDS = ["id", "severity", "title", "evidence", "next_step", "qa_status", "area"]


def _csv(tmp_path, rows, name="f.csv"):
    p = tmp_path / name
    with open(p, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})
    return p


def _row(i, sev="High", qa="validated", **kw):
    r = {"id": f"H-{i}", "severity": sev, "title": f"Finding {i}", "evidence": f"describe-trails returned [] ({i})",
         "next_step": "Create a trail", "qa_status": qa, "area": "Logging"}
    r.update(kw)
    return r


def test_final_render_refuses_pending(tmp_path):
    fs = load_findings(_csv(tmp_path, [_row(1), _row(2, qa="pending")]))
    with pytest.raises(QAGateError, match="not QA-reviewed: H-2"):
        render(fs, META, tmp_path / "r.pdf")
    assert not (tmp_path / "r.pdf").exists()


def test_draft_allows_pending_and_marks_every_page(tmp_path):
    fs = load_findings(_csv(tmp_path, [_row(i, qa="pending") for i in range(1, 30)]))
    gate = render(fs, META, tmp_path / "r.pdf", draft=True, compress=False)
    raw = (tmp_path / "r.pdf").read_bytes()
    assert gate["mode"] == "DRAFT" and gate["pages"] >= 2
    assert raw.count(LABEL.encode()) == gate["pages"] + 1  # every footer + the page-1 label line
    assert raw.count(b"REH-TEST-1") == gate["pages"]
    assert raw.count(b"DRAFT  ") >= gate["pages"]


def test_rejected_findings_excluded_and_counts_match(tmp_path):
    rows = [_row(1), _row(2, sev="Medium"), _row(3, sev="Low", qa="rejected"), _row(4, sev="informational")]
    gate = render(load_findings(_csv(tmp_path, rows)), META, tmp_path / "r.pdf", compress=False)
    assert gate["included"] == 3 and gate["rejected"] == ["H-3"]
    assert gate["severity_counts"] == {"Critical": 0, "High": 1, "Medium": 1, "Low": 0, "Info": 1}
    raw = (tmp_path / "r.pdf").read_bytes()
    assert b"Finding 1" in raw and b"Finding 3" not in raw


@pytest.mark.parametrize("bad, field", [({"severity": "Severe"}, "severity"), ({"evidence": ""}, "missing"),
                                        ({"qa_status": "maybe"}, "qa_status")])
def test_invalid_rows_fail_the_gate(tmp_path, bad, field):
    with pytest.raises(QAGateError, match=field):
        load_findings(_csv(tmp_path, [_row(1, **bad)]))


def test_duplicate_id_fails(tmp_path):
    with pytest.raises(QAGateError, match="duplicate"):
        load_findings(_csv(tmp_path, [_row(1), _row(1)]))


@pytest.mark.parametrize("text", ["Fully insured engagement", "This environment is certified", "Savings guaranteed",
                                  "Terms are attorney-approved"])
def test_banned_claims_detected(text):
    assert banned_claims([text])


@pytest.mark.parametrize("text", ["No guaranteed outcome", "This is not a certification", "No pentest, certification or SOC"])
def test_negated_exclusions_allowed(text):
    assert banned_claims([text]) == []


def test_banned_claim_in_finding_blocks_render(tmp_path):
    fs = load_findings(_csv(tmp_path, [_row(1, next_step="Fix it; results guaranteed")]))
    with pytest.raises(QAGateError, match="guaranteed"):
        render(fs, META, tmp_path / "r.pdf")


def test_cli_writes_pdf_and_qa_sidecar(tmp_path, capsys):
    meta = tmp_path / "m.json"
    meta.write_text(json.dumps(META))
    out = tmp_path / "out" / "report.pdf"
    assert main(["--findings", str(_csv(tmp_path, [_row(1)])), "--meta", str(meta), "--out", str(out)]) == 0
    assert out.read_bytes().startswith(b"%PDF")
    qa = json.loads((tmp_path / "out" / "report.pdf.qa.json").read_text())
    assert qa["mode"] == "FINAL" and qa["included"] == 1 and len(qa["inputs"]["findings_sha256"]) == 64


def test_cli_gate_failure_exit_1(tmp_path, capsys):
    meta = tmp_path / "m.json"
    meta.write_text(json.dumps(dict(META, label="")))
    assert main(["--findings", str(_csv(tmp_path, [_row(1)])), "--meta", str(meta), "--out", str(tmp_path / "r.pdf")]) == 1
    assert "missing label" in capsys.readouterr().err


# ---- branding (owner decisions 1, 2 and 4, 2026-12-29) ---------------------------------------------------------------
import hashlib  # noqa: E402
import zlib  # noqa: E402

from audit import curated  # noqa: E402


def _pdf_text(path) -> str:
    """Uncompressed PDF (compress=False) so text and colour operators can be inspected."""
    return path.read_bytes().decode("latin-1")


def _thd_meta(**kw):
    m = dict(META, branding="thd")
    m.update(kw)
    return m


def _partner_meta(**kw):
    m = dict(META, branding="partner", partner_name="Example Managed Services", prepared_by="Example Managed Services",
             title="Cloud infrastructure assessment")
    m.update(kw)
    return m


def test_pinned_thd_logo_matches_the_brand_library():
    assert hashlib.sha256(curated.THD_LOGO.read_bytes()).hexdigest() == curated.THD_LOGO_SHA256


def test_thd_branding_adds_logo_legal_line_and_corporate_palette(tmp_path):
    out = tmp_path / "thd.pdf"
    gate = render(load_findings(_csv(tmp_path, [_row(1)])), _thd_meta(), out, compress=False)
    pdf = _pdf_text(out)
    assert gate["branding"] == "thd" and "/Subtype /Image" in pdf
    assert "THD Agentic Systems, a brand of THD Business Solutions LLC" in pdf and "Decoded Holdings" not in pdf and "support@thdagentic.com" in pdf
    assert "https://thdagentic.com" in pdf and "d/b/a" not in pdf.lower() and "Systems LLC" not in pdf.replace("Holdings LLC", "")
    assert ".003922 .098039 .25098 rg" in pdf          # navy #011940 as a fill colour
    assert LABEL in pdf                                 # existing label rule kept


def test_default_branding_is_unchanged_product_page(tmp_path):
    out = tmp_path / "none.pdf"
    render(load_findings(_csv(tmp_path, [_row(1)])), dict(META), out, compress=False)
    pdf = _pdf_text(out)
    assert "/Subtype /Image" not in pdf and "Business Solutions" not in pdf and "Decoded Holdings" not in pdf and ".027451 .035294 .062745 rg" in pdf   # #070910


def test_partner_branding_has_no_thd_logo_name_or_colours(tmp_path):
    out = tmp_path / "partner.pdf"
    gate = render(load_findings(_csv(tmp_path, [_row(1), _row(2, sev="Low")])), _partner_meta(partner_accent="#2b7a78"), out,
                  compress=False)
    pdf = _pdf_text(out)
    assert gate["branding"] == "partner" and "Example Managed Services" in pdf and LABEL in pdf
    for banned in ("THD", "thdagentic", "Agentic", "Decoded", "Business Solutions", "/Subtype /Image"):
        assert banned not in pdf, banned
    for navy_or_copper in (".003922 .098039 .25098", ".866667 .443137 .082353", ".74902 .333333 .043137"):
        assert navy_or_copper not in pdf


@pytest.mark.parametrize("field,value", [("prepared_by", "THD Agentic Systems"), ("summary", "Delivered by THD."),
                                         ("prepared_by", "Business Solutions LLC"),
                                         ("customer", "Client via Cloud Decoded")])
def test_partner_report_refuses_thd_names_in_inputs(tmp_path, field, value):
    with pytest.raises(QAGateError, match="names THD"):
        render(load_findings(_csv(tmp_path, [_row(1)])), _partner_meta(**{field: value}), tmp_path / "x.pdf")


def test_partner_report_refuses_thd_names_in_findings(tmp_path):
    with pytest.raises(QAGateError, match="names THD"):
        render(load_findings(_csv(tmp_path, [_row(1, title="Role created by thdagentic onboarding")])), _partner_meta(), tmp_path / "x.pdf")


@pytest.mark.parametrize("meta", [dict(META, branding="corporate"), dict(META, branding="partner"),
                                  dict(META, branding="partner", partner_name="P", partner_accent="blue")])
def test_branding_inputs_are_validated(tmp_path, meta):
    with pytest.raises(QAGateError):
        render(load_findings(_csv(tmp_path, [_row(1)])), meta, tmp_path / "x.pdf")


def test_a_tampered_logo_is_refused(tmp_path, monkeypatch):
    fake = tmp_path / "logo.png"
    fake.write_bytes(b"\x89PNG\r\n\x1a\n" + b"redrawn")
    monkeypatch.setattr(curated, "THD_LOGO", fake)
    with pytest.raises(QAGateError, match="sha256"):
        render(load_findings(_csv(tmp_path, [_row(1)])), _thd_meta(), tmp_path / "x.pdf")
