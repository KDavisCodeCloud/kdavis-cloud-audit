"""Entry point: python -m audit --provider aws|azure --output report [--dry-run] [--submit]
             [--exclude-rg GLOB] [--exclude-resource GLOB] [--exclude-tag KEY=GLOB] [--exclude-file PATH]"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Optional

from audit.config import load_config
from audit.findings import sort_by_priority
from audit.reporter import build_report, write_json_report, write_pdf_report
from audit.sanitizer import sanitize_findings
from audit.scope import ScopeRuleError, apply_scope, load_rules_file, parse_rule

_DRY_RUN_PLAN = {
    "aws": [
        "Cost Explorer (last 30 days spend + anomalies)",
        "EC2 (stopped instances, underutilized burstable instances)",
        "RDS (stopped instances, Multi-AZ on dev/test)",
        "S3 (missing lifecycle policies, unbounded versioning)",
        "Security Hub (HIGH/CRITICAL findings)",
        "IAM (root MFA, stale access keys, users without MFA)",
        "Trusted Advisor (if Business/Enterprise support)",
    ],
    "azure": [
        "Cost Management (last 30 days by resource group)",
        "Advisor (cost recommendations, then security)",
        "VMs (deallocated, underutilized)",
        "Unattached managed disks",
        "Storage accounts with no lifecycle management policy",
        "CIS 4.1: storage accounts without secure transfer (HTTPS-only) required",
        "CIS 4.17: storage accounts allowing Blob anonymous public access",
        "CIS 7.1/7.2: network security groups exposing RDP/SSH to the internet",
        "Security Center / Defender for Cloud (High severity assessments)",
        "Empty resource groups",
    ],
}


def _parse_args(argv):
    parser = argparse.ArgumentParser(prog="python -m audit", description="Cloud waste + security audit CLI")
    parser.add_argument("--provider", choices=["aws", "azure"], required=True)
    parser.add_argument("--output", default="./reports", help="Directory to write reports into")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be scanned, make no API calls")
    parser.add_argument("--submit", action="store_true", help="Also submit sanitized findings to Cloud Decoded")
    scope = parser.add_argument_group("scope exclusions (applied before sanitization; see audit/scope.py)")
    scope.add_argument("--exclude-rg", action="append", default=[], metavar="GLOB", help="Azure resource group to exclude")
    scope.add_argument("--exclude-resource", action="append", default=[], metavar="GLOB", help="resource_id glob to exclude")
    scope.add_argument("--exclude-tag", action="append", default=[], metavar="KEY=GLOB", help="exclude resources with this tag")
    scope.add_argument("--exclude-file", metavar="PATH", help="file of rules: rg:<glob> / resource:<glob> / tag:<k>=<glob>")
    return parser.parse_args(argv)


def _scope_rules(args):
    rules = [parse_rule(f"rg:{g}") for g in args.exclude_rg]
    rules += [parse_rule(f"resource:{g}") for g in args.exclude_resource]
    rules += [parse_rule(f"tag:{t}") for t in args.exclude_tag]
    if args.exclude_file:
        rules += load_rules_file(Path(args.exclude_file))
    return rules


def _submit_findings(report: dict, api_url: str, api_key: str) -> Optional[dict]:
    body = json.dumps(report).encode("utf-8")
    request = urllib.request.Request(
        f"{api_url.rstrip('/')}/api/v1/audit/submit",
        data=body,
        method="POST",
        # Cloud Decoded authenticates with X-Workspace-Token, not a Bearer
        # token (api/middleware/auth.py:get_workspace) -- CLOUD_DECODED_API_KEY
        # is a workspace token issued by POST /api/v1/workspaces, not an
        # arbitrary API key.
        headers={"Content-Type": "application/json", "X-Workspace-Token": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        print(f"Submission failed: HTTP {exc.code} {exc.reason}.", file=sys.stderr)
        return None
    except urllib.error.URLError as exc:
        print(f"Submission failed: could not reach {api_url} ({exc.reason}).", file=sys.stderr)
        return None


def main(argv=None) -> int:
    args = _parse_args(argv)

    try:
        rules = _scope_rules(args)
    except (ScopeRuleError, OSError) as exc:
        print(f"Scope exclusions not usable: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        print(f"[dry-run] Would scan {args.provider}:")
        for item in _DRY_RUN_PLAN[args.provider]:
            print(f"  - {item}")
        for rule in rules:
            print(f"[dry-run] Would exclude: {rule.text}")
        print("[dry-run] No API calls made, nothing written.")
        return 0

    cfg = load_config()
    if args.submit and not cfg.can_submit:
        print(
            "--submit requires CLOUD_DECODED_API_URL and CLOUD_DECODED_API_KEY to be set in .env. "
            "Note: the server-side POST /api/v1/audit/submit endpoint (Phase 2C) does not exist yet "
            "either way, so submission will fail even once those are set.",
            file=sys.stderr,
        )
        return 1

    start = time.time()
    try:
        if args.provider == "aws":
            from audit.providers.aws import AWSProvider  # deferred: touches credentials on import-time client use

            findings = AWSProvider().collect()
        else:
            from audit.providers.azure import AzureConfigError, AzureProvider  # deferred: same reason

            try:
                azure = AzureProvider()
                findings = azure.collect()
                if azure.suppressed:
                    print(f"Suppressed {len(azure.suppressed)} provider recommendation(s) whose resource no longer "
                          "exists or no longer matches the advice (verified against live state).", file=sys.stderr)
            except AzureConfigError as exc:
                print(str(exc), file=sys.stderr)
                return 1
    except Exception as exc:  # noqa: BLE001 - top-level CLI guard, not a swallow inside the provider
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 1
    duration = time.time() - start

    scoped = apply_scope(findings, rules)
    sanitized = sanitize_findings(scoped.kept)
    report = build_report(sanitized, provider=args.provider, scan_duration_seconds=duration)
    if rules:
        report["scope"] = scoped.summary(rules)

    output_dir = Path(args.output)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"findings_{timestamp}.json"
    pdf_path = output_dir / f"findings_report_{timestamp}.pdf"
    write_json_report(report, json_path)
    write_pdf_report(report, sanitized, pdf_path)

    summary = report["summary"]
    print(f"Scan complete in {duration:.1f}s.")
    print(f"Total findings: {summary['total_findings']}")
    if rules:
        print(f"Excluded by scope rules: {len(scoped.excluded)} ({report['scope']['excluded_by_rule']})")
    print(f"Estimated monthly waste: ${summary['total_estimated_monthly_waste_usd']:,.2f}")
    print(f"Estimated annual waste:  ${summary['total_estimated_annual_waste_usd']:,.2f}")
    print(f"JSON report: {json_path}")
    print(f"PDF report:  {pdf_path}")

    top3 = sort_by_priority(sanitized)[:3]
    if top3:
        print("\nTop findings:")
        for f in top3:
            print(f"  [{f.severity.value}] {f.title} ({f.service}) — ${f.estimated_monthly_waste_usd:,.2f}/mo")

    if args.submit:
        result = _submit_findings(report, cfg.cloud_decoded_api_url, cfg.cloud_decoded_api_key)
        if result is None:
            return 1

        print(f"\nSubmitted to Cloud Decoded — audit_id {result['audit_id']} (status: {result['status']}).")
        if result.get("analysis_error"):
            print(f"Analysis did not complete: {result['analysis_error']}", file=sys.stderr)
        elif result.get("items"):
            print(f"Remediation plan ({len(result['items'])} action items):")
            for item in result["items"]:
                print(f"  [{item['severity']}] {item['title']} — ${item['estimated_monthly_waste_usd']:,.2f}/mo")

    return 0


if __name__ == "__main__":
    sys.exit(main())
