# kdavis-cloud-audit

A free-to-run CLI that scans your own AWS or Azure account (read-only) and
produces a findings report showing dollar waste and security gaps. Nothing
leaves your machine except a sanitized findings file, and only if you pass
`--submit`.

**Status:** Phases 2A (AWS), 2B (Azure), and 2C (optional Cloud Decoded
submission) are all built and tested. See `EXECUTION_ORDER.md` for details.

## Install

```bash
git clone <this repo>
cd kdavis-cloud-audit
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill in values only if you plan to use --submit
```

## Run

AWS uses your existing credentials (`~/.aws/credentials`) — never asks you
to paste a key:

```bash
python -m audit --provider aws --output ./reports
```

Azure uses your local `az login` session (`DefaultAzureCredential`) — run
`az login` first if you haven't:

```bash
python -m audit --provider azure --output ./reports
```

Either writes:
- `./reports/findings_<timestamp>.json` — sanitized findings + summary
- `./reports/findings_report_<timestamp>.pdf` — a formatted report you can
  hand to a prospect

Add `--dry-run` to see what would be scanned without making any cloud API
calls. Add `--submit` to also send the sanitized JSON to Cloud Decoded for
a prioritized remediation plan (requires `CLOUD_DECODED_API_URL` and
`CLOUD_DECODED_API_KEY` — a workspace token from `POST /api/v1/workspaces`
— in `.env`; see `.env.example`).

## What it never does

- Never asks you for cloud credentials directly.
- Never sends account/subscription/tenant IDs, ARNs, access keys, IP
  addresses, or PII-looking resource names anywhere — everything is
  redacted before it's written to disk or transmitted (see
  `audit/sanitizer.py`).
- Never modifies anything in your cloud account. Read-only, always.
- Never auto-executes a remediation, even after you approve it in Cloud
  Decoded. Approving marks it as reviewed for a human to act on manually.
