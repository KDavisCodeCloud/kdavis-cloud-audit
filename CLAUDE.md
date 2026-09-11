# CLAUDE.md — kdavis-cloud-audit

## What this is

A standalone Python CLI that scans a prospect's AWS or Azure environment
(read-only, using their own local credentials) and produces a findings
report showing dollar waste and security gaps. It is the free sales
instrument for Cloud Decoded / THD Agentic Systems — Kelvin runs it against
his own AWS account first to generate the demo artifact he shows prospects.

Optionally, sanitized findings can be submitted to the Cloud Decoded backend
(`kdavis-agentic-platform`, `POST /api/v1/audit/submit` — not built yet, see
EXECUTION_ORDER.md Phase 2C) for LangGraph-driven remediation analysis. Local
mode (CLI only, no submission) always works standalone.

## Stack

- Python 3.11+
- boto3 (AWS provider)
- azure-identity + azure-mgmt-* (Azure provider, Phase 2B)
- reportlab for PDF generation — confirmed available in this environment
  (v5.0.1) as of 2026-09-10; weasyprint is NOT installed here, so reportlab
  is the committed choice, not a placeholder pending a check.
- pytest

## Non-negotiables (inherited from THD Agentic Systems global rules)

- No stubs shipped as "done" — a module is either fully implemented with
  tests, or it's an explicit stub awaiting its phase (see EXECUTION_ORDER.md).
- Never sends unsanitized cloud data anywhere. `sanitizer.py` runs on every
  finding before it touches JSON output, the PDF, or an API submission.
- Never asks for cloud credentials directly — reads `~/.aws/credentials` /
  local `az login` session only.
- No hardcoded secrets or endpoints. All config via `.env`, loaded through
  `audit/config.py`, with `.env.example` always committed and kept in sync.
- Tests written alongside each module, not after — target 80%+ coverage on
  `providers/`, `sanitizer.py`, and `findings.py`.
- No auto-execution of any remediation, ever — this tool only reads and
  reports. The paid FinOps agent (separate, future repo) is what acts on
  findings, and even that stays HITL-gated with no auto-execution.

## Design system (for PDF + any future web surface)

Background `#070910` · Primary blue `#5a96ff` / `#2f6fe6` · Amber `#f5a623`
· Green `#3fd17a` · Space Grotesk (headings) · IBM Plex Sans (body) ·
JetBrains Mono (code/resource IDs/data values).

## Repo structure

```
kdavis-cloud-audit/
├── CLAUDE.md
├── EXECUTION_ORDER.md
├── README.md
├── .env.example
├── requirements.txt
├── audit/
│   ├── __init__.py
│   ├── providers/
│   │   ├── __init__.py
│   │   ├── aws.py          # Phase 2A
│   │   └── azure.py        # Phase 2B
│   ├── cli.py               # Phase 2A
│   ├── sanitizer.py         # Phase 2A
│   ├── findings.py          # Phase 2A
│   ├── reporter.py          # Phase 2A
│   └── config.py            # Phase 2A
└── tests/
    ├── __init__.py
    ├── test_aws_provider.py    # Phase 2A
    ├── test_sanitizer.py       # Phase 2A
    └── test_reporter.py        # Phase 2A
```

## Session rules

- Read this file and EXECUTION_ORDER.md at the start of every session.
- Do not start a phase out of order — EXECUTION_ORDER.md's numbered sequence
  is authoritative.
- Do not write provider/sanitizer/reporter implementation without its test
  file in the same session.
- Stop and ask before submitting anything to the Cloud Decoded API — that
  integration point doesn't exist yet (Phase 2C).

## Current status

Phase: 2B complete (2026-09-10). Azure provider (Cost Management, Advisor,
VMs, unattached disks, storage accounts, Security Center, empty resource
groups) plus sanitizer additions (subscription/tenant IDs, resource group /
storage account PII) implemented and tested. `--provider azure` fully wired
in `cli.py`. 95 tests total, ~89% coverage.

No live Azure scan artifact yet — Kelvin's local `az` CLI session hit two
separate real auth issues (a stale token cache, then an MFA Conditional
Access policy requiring full interactive browser login) that need to be
resolved on his end, not a code issue. The provider's graceful-failure path
was confirmed live against both real failures (clean "run az login" notes,
no crash) — that's real signal the error handling works, just not the full
positive-case demo AWS got. Run `python -m audit --provider azure --output
./reports` again once `az login` succeeds with MFA for a real report.

Phase: 2C complete (2026-09-11). `--submit` fixed to send `X-Workspace-Token`
(was incorrectly sending `Authorization: Bearer` — would have 401'd on
every real attempt) and now parses + prints the returned remediation plan
instead of discarding the response body. Server-side
`POST /api/v1/audit/submit` / `GET /api/v1/audit/{id}/report` /
`POST /api/v1/audit/items/{id}/approve|dismiss` built in
kdavis-agentic-platform (migration 019, `agents/audit_analysis/`,
`api/routes/audit.py`) — see that repo's GAPS.md and this session's commits
for detail. 95 tests total in this repo, ~89% coverage.

Verified fully live end-to-end 2026-09-11: real AWS scan (9 findings) ->
real submission -> real LLM analysis grouped them into 6 prioritized
action items -> approve/dismiss both confirmed working. Test workspace and
its cascaded rows cleaned up afterward.

Next action: none currently planned. All three EXECUTION_ORDER.md phases
(2A AWS, 2B Azure, 2C submission API) are done. Anything further (a
dashboard UI for the remediation plan, FinOps/Compliance agents, etc.) is
new scope requiring its own go-ahead.
