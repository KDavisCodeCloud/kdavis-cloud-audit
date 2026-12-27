"""DataSanitizationShield — strips account IDs, ARNs, access keys, IPs, and
PII-pattern resource names from findings before they're written to disk or
submitted anywhere.

What remains after sanitization: service name, resource type, finding
category, dollar amount, severity, and remediation text (scrubbed of any
embedded secrets).
"""

import re
from dataclasses import replace

from audit.findings import Finding

_ARN_RE = re.compile(r"arn:aws:([a-zA-Z0-9\-]*):([a-z0-9\-]*):(\d{12}):([^\s\"',]+)")
_ACCOUNT_ID_RE = re.compile(r"\b\d{12}\b")
_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b")

_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
# Full ARM resource ID: /subscriptions/<guid>/resourceGroups/<rg>/providers/<ns>/<type>/<name>
_AZURE_RESOURCE_ID_RE = re.compile(
    rf"/subscriptions/{_GUID}/resourceGroups/[^/]+/providers/([^/]+)/([^/]+)/[^\s\"',/]+",
    re.IGNORECASE,
)
_AZURE_SUBSCRIPTION_PATH_RE = re.compile(rf"/subscriptions/({_GUID})", re.IGNORECASE)
_BARE_GUID_RE = re.compile(rf"\b{_GUID}\b")

# AWS resource ID convention: <type-prefix>-<hex/unique suffix>, e.g. i-0a1b2c3d4e
_PREFIXED_RESOURCE_ID_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9]*)-[0-9a-fA-F]{6,}$")

_BUCKET_LIKE_TYPES = {"bucket", "s3_bucket", "s3-bucket"}
_RESOURCE_GROUP_TYPES = {"resource_group"}
_STORAGE_ACCOUNT_TYPES = {"storage_account"}

# Identity-bearing resource types: the resource_id itself IS a person's name
# or an account-scoped identifier, unlike EC2/RDS resource IDs. Always
# redacted, unconditionally -- no bucket-style "only if it looks like PII"
# check, since an IAM username or account alias is identifying by definition.
_IDENTITY_TYPES = {"user", "iam_user"}


def _redact_arn(match: re.Match) -> str:
    service = match.group(1) or "unknown"
    resource = match.group(4) or ""
    resource_type = re.split(r"[/:]", resource, maxsplit=1)[0] or "resource"
    return f"ARN-REDACTED:{service}:{resource_type}"


def _redact_azure_resource_id(match: re.Match) -> str:
    provider = match.group(1) or "unknown"
    resource_type = match.group(2) or "resource"
    return f"AZURE-RESOURCE-REDACTED:{provider}:{resource_type}"


def scrub_text(text: str) -> str:
    """Strip ARNs, account/subscription/tenant IDs, access keys, and IPs from free text."""
    if not text:
        return text
    text = _ARN_RE.sub(_redact_arn, text)
    text = _ACCESS_KEY_RE.sub("KEY-REDACTED", text)
    # Azure GUID-shaped patterns MUST run before the AWS 12-digit account-ID
    # check below: a GUID's last segment (12 hex chars) can be all-digits by
    # chance (e.g. ...-555555555555), which \b\d{12}\b would otherwise eat
    # first and corrupt the GUID before these patterns ever see it whole.
    # Full ARM resource IDs first (most specific -- consumes the subscription
    # GUID as part of the match), then a bare "/subscriptions/<guid>" (e.g. a
    # scope string with no resource path), then any remaining standalone GUID
    # -- most likely a tenant ID or other AAD identifier at that point.
    text = _AZURE_RESOURCE_ID_RE.sub(_redact_azure_resource_id, text)
    text = _AZURE_SUBSCRIPTION_PATH_RE.sub("/subscriptions/SUB-REDACTED", text)
    text = _BARE_GUID_RE.sub("TENANT-REDACTED", text)
    text = _ACCOUNT_ID_RE.sub("ACCT-REDACTED", text)
    text = _IPV4_RE.sub("IP-REDACTED", text)
    return text


def _contains_pii(text: str) -> bool:
    return bool(_EMAIL_RE.search(text) or _SSN_RE.search(text) or _PHONE_RE.search(text))


def sanitize_resource_id(resource_type: str, resource_id: str) -> str:
    if not resource_id:
        return resource_id

    if resource_type.lower() in _IDENTITY_TYPES:
        return "USER-REDACTED"

    if resource_type.lower() in _BUCKET_LIKE_TYPES:
        if _contains_pii(resource_id):
            return "BUCKET-REDACTED"
        return scrub_text(resource_id)

    if resource_type.lower() in _RESOURCE_GROUP_TYPES:
        if _contains_pii(resource_id):
            return "RG-REDACTED"
        return scrub_text(resource_id)

    if resource_type.lower() in _STORAGE_ACCOUNT_TYPES:
        if _contains_pii(resource_id):
            return "STORAGE-REDACTED"
        return scrub_text(resource_id)

    match = _PREFIXED_RESOURCE_ID_RE.match(resource_id)
    if match:
        return f"{match.group(1)}-REDACTED"

    return scrub_text(resource_id)


def sanitize_finding(finding: Finding) -> Finding:
    return replace(
        finding,
        resource_id=sanitize_resource_id(finding.resource_type, finding.resource_id),
        title=scrub_text(finding.title),
        description=scrub_text(finding.description),
        remediation=scrub_text(finding.remediation),
        # Provenance is kept as-is: provider_ref is the provider's recommendation/assessment NAME (a hash
        # or assessment-type GUID, not a tenant/subscription/resource id) and provider_updated_at is a
        # timestamp. The free-text verification reason is scrubbed like every other text field.
        verification_reason=scrub_text(finding.verification_reason),
    )


def sanitize_findings(findings: list[Finding]) -> list[Finding]:
    return [sanitize_finding(f) for f in findings]
