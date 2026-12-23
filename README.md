# kdavis-cloud-audit

A read-only CLI that scans your own AWS or Azure account and produces a
findings report of cost waste and security gaps — a JSON file plus a
formatted PDF you can hand to a prospect or customer. It never asks you to
paste a cloud credential, never modifies anything in the account it scans,
and never sends data anywhere unless you explicitly pass `--submit`.

It's also usable as a plain Python library: `audit.providers.aws.AWSProvider`
and `audit.providers.azure.AzureProvider` both expose a `.collect()` method
returning a list of `Finding` objects, independent of the CLI.

## How it works

- **AWS** (`audit/providers/aws.py`) connects with `boto3.Session()`, which
  picks up the default AWS credential chain (`~/.aws/credentials`,
  environment variables, or an attached role) — the tool never accepts a
  key directly. It collects from Cost Explorer, EC2, RDS, S3, Security Hub,
  IAM, and Trusted Advisor (if the account has Business/Enterprise
  support).
- **Azure** (`audit/providers/azure.py`) connects with
  `azure.identity.DefaultAzureCredential`, which picks up your local
  `az login` session. The subscription scanned comes from
  `AZURE_SUBSCRIPTION_ID` if set, otherwise from `az account show`. It
  collects from Cost Management, Advisor, VMs, managed disks, Storage
  Accounts, Security Center/Defender for Cloud, and network security
  groups (checking for internet-exposed RDP/SSH).
- Each data source is collected independently — a missing IAM permission or
  unavailable API produces one informational finding rather than crashing
  the whole scan.
- Dollar estimates are only reported where they rest on a documented,
  defensible rate (e.g. attached EBS/managed-disk size × an approximate
  GB-month rate hardcoded in the provider file). Anything that can't be
  responsibly priced reports `$0` and says so in the description rather
  than fabricate a number.
- Every finding is run through `audit/sanitizer.py` (a
  `DataSanitizationShield`) before it's written to disk or submitted
  anywhere: ARNs, AWS account IDs, Azure subscription/tenant GUIDs and
  resource IDs, access keys, IPs, emails, SSNs, and phone numbers are
  redacted. IAM/AAD user resource IDs are always redacted outright.
- `audit/reporter.py` builds the JSON report and a PDF (via `reportlab`)
  styled after the Cloud Decoded dark design system (`#070910` background,
  blue/amber/green severity colors).

## Tech stack

- Python 3.11+
- `boto3` (AWS SDK) — core dependency
- `azure-identity` + the `azure-mgmt-*` SDK family — optional `azure` extra
- `reportlab` — PDF report generation
- `python-dotenv` — loads `.env` for optional configuration
- `pytest` / `pytest-cov` — test suite (`tests/`, one file per module)

## Install

```bash
git clone <this repo>
cd kdavis-cloud-audit
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # only needed if you plan to use --submit
```

`requirements.txt` installs both the AWS and Azure dependency sets. If
installing via `pyproject.toml` instead, Azure support is an extra:

```bash
pip install -e .            # AWS only
pip install -e ".[azure]"   # + Azure
pip install -e ".[dev]"     # + pytest/pytest-cov
```

## Run

```bash
python -m audit --provider aws --output ./reports
python -m audit --provider azure --output ./reports
```

CLI flags (`audit/cli.py`):

| Flag | Effect |
|---|---|
| `--provider {aws,azure}` | Required. Which cloud to scan. |
| `--output <dir>` | Directory to write reports into (default `./reports`). |
| `--dry-run` | Prints which checks would run; makes no cloud API calls, writes nothing. |
| `--submit` | Also POSTs the sanitized JSON report to Cloud Decoded for a prioritized remediation plan. |
| `--exclude-rg <glob>` | Drop findings in matching Azure resource groups (repeatable). |
| `--exclude-resource <glob>` | Drop findings whose resource ID matches (repeatable). |
| `--exclude-tag <key>=<glob>` | Drop findings for resources carrying the tag (EC2, RDS and Azure resources only). |
| `--exclude-file <path>` | One rule per line: `rg:<glob>`, `resource:<glob>`, `tag:<key>=<glob>`; `#` comments. |

Scope exclusions run before sanitization (`audit/scope.py`). The JSON report gains a `scope` block with
the rules, the number of findings each removed, and a note that tag rules apply only where tags were
collected. Aggregate findings (top-5 spend lists) are not split by scope. An invalid rule stops the
run before any API call (exit 2).

IAM checks skip two known false positives: "no MFA" is raised only for users with a console password
(`iam:GetLoginProfile`; if that read is denied the finding says "console password not verified"), and
"not rotated" applies to active keys only.

A scan writes two timestamped files into the output directory:
- `findings_<timestamp>.json` — sanitized findings + summary
- `findings_report_<timestamp>.pdf` — the formatted PDF report

and prints a summary plus the top 3 findings by priority to stdout.

### Curated customer report (`python -m audit.curated`)

```bash
python -m audit.curated --findings curated.csv --meta report.json --out report.pdf [--draft]
```

Renders only human-reviewed findings into the customer PDF. The CSV needs `id, severity, title,
evidence, recommendation` (or `next_step`), and `qa_status` = `validated | rejected | pending`. A FINAL
render refuses pending findings, unknown severities, duplicate ids, missing fields and banned claims
(insurance, attorney approval, certification, guaranteed outcomes). Rejected findings are listed by id
in the quality-review section, not in the body. The `label` from the meta JSON is printed in every
page footer. A `<out>.qa.json` sidecar records counts, page count and input hashes. See the module
docstring for the meta fields.

### `--submit`

Requires `CLOUD_DECODED_API_URL` and `CLOUD_DECODED_API_KEY` in `.env` (see
`.env.example`). `CLOUD_DECODED_API_KEY` is a **workspace token** issued by
`POST /api/v1/workspaces` on that API — not an arbitrary API key. The
report is POSTed to `{api_url}/api/v1/audit/submit` with an
`X-Workspace-Token` header. Note: `audit/cli.py` itself documents that this
server-side endpoint does not exist yet, so submission will currently fail
even with both values set.

## Environment variables

From `.env.example`:

| Variable | Required for | Notes |
|---|---|---|
| `CLOUD_DECODED_API_URL` | `--submit` only | Base URL of the Cloud Decoded API. |
| `CLOUD_DECODED_API_KEY` | `--submit` only | A workspace token from `POST /api/v1/workspaces`, not an arbitrary key. |

`AZURE_SUBSCRIPTION_ID` is also read (in `audit/providers/azure.py`) to pick
which subscription to scan, falling back to the active `az` CLI
subscription if unset.

## Directory structure

```
audit/
├── __main__.py       # python -m audit entry point
├── cli.py            # argument parsing, scan orchestration, --submit
├── config.py         # .env-backed Config (Cloud Decoded URL/key)
├── findings.py        # Finding/Category/Severity dataclasses, sort/summarize
├── reporter.py        # JSON + PDF report generation (reportlab)
├── sanitizer.py       # DataSanitizationShield — redacts findings pre-write
└── providers/
    ├── aws.py         # boto3-based collector
    └── azure.py       # azure-identity/azure-mgmt-based collector
tests/                 # pytest suite, one file per module above
reports/               # default --output destination
```

## Test

```bash
pip install -e ".[dev]"
pytest
```

---

**Built by** [Kelvin Davis](https://www.linkedin.com/in/kelvin-davis) — flagship product: [Cloud Decoded](https://theclouddecoded.com)
