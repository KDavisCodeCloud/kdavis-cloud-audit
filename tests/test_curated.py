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
