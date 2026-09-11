# EXECUTION_ORDER.md — kdavis-cloud-audit

Numbered phase sequence. Do not reorder. Do not start the next phase without
Kelvin's go-ahead — each phase ends with a status summary and a stop.

## Phase 2A — AWS provider (not started)

1. `audit/config.py` — load all config from `.env` (never hardcoded):
   `CLOUD_DECODED_API_URL`, `CLOUD_DECODED_API_KEY`.
2. `audit/findings.py` — the finding dataclass/schema + `WASTE | SECURITY |
   COMPLIANCE` categorization, shared by every provider. Write
   `tests/test_findings.py` alongside it (not listed in the original tree
   but required by the "tests alongside code" rule if this file grows
   real logic beyond a plain schema).
3. `audit/sanitizer.py` — DataSanitizationShield: strips AWS account IDs,
   ARNs, access key IDs, IPv4 addresses, PII-pattern bucket names, and
   resource unique identifiers (keeping only the type prefix, e.g.
   `i-REDACTED`). Write `tests/test_sanitizer.py` alongside it — cover every
   pattern above with a positive and negative case.
4. `audit/providers/aws.py` — boto3-based collector reading
   `~/.aws/credentials` automatically:
   - Cost Explorer (last 30 days, top 5 services, >20% day-over-day spikes)
   - EC2 (stopped >7 days, t2/t3 <5% avg CPU over 7 days)
   - RDS (stopped >1 day, multi-AZ on dev/test-tagged instances)
   - S3 (no lifecycle policy + >1GB, versioning enabled with no expiry)
   - Security Hub (HIGH/CRITICAL, last 30 days; note as a finding itself if
     not enabled)
   - IAM (`get_account_summary`: root MFA, keys not rotated >90 days, users
     without MFA)
   - Trusted Advisor (if Business/Enterprise support; skip + note otherwise)
   Every service call fails gracefully — a missing permission or unavailable
   service produces a note, never a crash. Write `tests/test_aws_provider.py`
   alongside it, mocking boto3 clients — no real AWS calls in tests.
5. `audit/reporter.py` — `findings.json` + `findings_report.pdf` via
   reportlab (confirmed installed; do not switch to weasyprint without
   re-checking the environment). PDF matches the design system in
   CLAUDE.md: exec summary page, findings table (HIGH→MEDIUM→LOW, then by
   dollar impact descending), remediation priority list (top 10). Write
   `tests/test_reporter.py` alongside it.
6. `audit/cli.py`:
   - `python -m audit --provider aws --output ./reports` → writes both
     report files, prints summary + top 3 findings to terminal.
   - `--submit` flag → also POSTs sanitized `findings.json` to
     `CLOUD_DECODED_API_URL` (requires Phase 2C to exist server-side first;
     until then this flag should fail clearly, not silently no-op).
   - `--dry-run` → shows what would be scanned, makes no API calls.
7. Run the full suite, confirm 80%+ coverage on `providers/aws.py`,
   `sanitizer.py`, `findings.py`.

**Phase 2A complete signal:** `✅ AWS AUDIT CLI READY` — Kelvin runs it
against his own AWS account, gets a real PDF. Stop and wait.

## Phase 2B — Azure provider (not started, after 2A ships)

Same CLI, same `findings.py` schema, same reporter, `--provider azure` flag.
`audit/providers/azure.py` via `DefaultAzureCredential` (local `az login`
session — fail with a clear fix-it message if no session exists):
- Cost Management (last 30 days by resource group)
- Advisor (cost recommendations first, then security)
- VMs (deallocated >7 days, <5% avg CPU over 7 days)
- Unattached managed disks
- Storage accounts with no access-tier policy
- Security Center assessments (High severity)
- Empty resource groups

Sanitizer additions: subscription IDs → `SUB-REDACTED`, resource group /
storage account names matching PII patterns → `RG-REDACTED` /
`STORAGE-REDACTED`, tenant IDs → `TENANT-REDACTED`.

**Phase 2B complete signal:** `✅ AZURE AUDIT CLI READY`. Stop and wait.

## Phase 2C — Report API endpoint (not started, added to kdavis-agentic-platform, after 2A + 2B)

This touches the Cloud Decoded backend repo, not this one:
- `POST /api/v1/audit/submit` — accepts sanitized `findings.json`, stores
  under `tenant_id` in Supabase (new migration required, 3-digit prefix,
  RLS + service-role policy first, per global CLAUDE.md rules), triggers a
  LangGraph analysis agent.
- LangGraph agent: findings → prioritized remediation plan → HITL-gated
  action items. No auto-execution, ever.
- `GET /api/v1/audit/{audit_id}/report` — returns analysis + remediation
  plan.

**Phase 2C complete signal:** `✅ AUDIT REPORT API READY`. Stop and wait.

---

Anything beyond Phase 2C (FinOps agent core, Compliance agent, their
dashboards, landing pages, onboarding flows, marketing wiring) belongs to
separate repos/sessions per the September build roadmap and is out of scope
for this file.
