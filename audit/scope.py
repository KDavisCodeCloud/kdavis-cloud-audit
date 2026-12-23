"""Scope-exclusion filter: drop findings for resources the engagement excludes.

An assessment's intake names exclusions (for example a live validation
resource group, or objects tagged purpose=validation). Before this filter
existed those findings had to be removed by hand (2026-12-21 rehearsal, risk
R2-5). The filter runs on the raw findings, BEFORE sanitization, because the
sanitizer redacts the identifiers the rules match on.

Rules (all matching is case-insensitive, `*`/`?` globs allowed):
  rg:<glob>         Azure resource group, matched against the
                    /resourceGroups/<name>/ segment of the resource ID, or
                    the resource-group finding itself
  resource:<glob>   the whole resource_id (an instance ID, bucket name or
                    full ARM ID)
  tag:<key>=<glob>  a resource tag; applies only where the collector had the
                    resource's tags (EC2, RDS and Azure resources). Findings
                    without tags never match a tag rule, so the report states
                    which rule types were applied and how many findings each
                    removed; reviewers still check the scope by hand.

A rules file holds one rule per line; blank lines and `#` comments are ignored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from audit.findings import Finding

_RG_SEGMENT = re.compile(r"/resourcegroups/([^/]+)", re.IGNORECASE)
_KINDS = ("rg", "resource", "tag")


class ScopeRuleError(ValueError):
    """A rule that cannot be parsed. Raised, never skipped: a silently ignored
    exclusion would put out-of-scope resources into a customer report."""


@dataclass(frozen=True)
class Rule:
    kind: str
    pattern: str
    tag_key: str = ""

    @property
    def text(self) -> str:
        if self.kind == "tag":
            return f"tag:{self.tag_key}={self.pattern}"
        return f"{self.kind}:{self.pattern}"

    def matches(self, finding: Finding) -> bool:
        if self.kind == "rg":
            names = [m.group(1) for m in _RG_SEGMENT.finditer(finding.resource_id or "")]
            if finding.resource_type == "resource_group":
                names.append((finding.resource_id or "").rstrip("/").rsplit("/", 1)[-1])
            return any(fnmatchcase(n.lower(), self.pattern) for n in names)
        if self.kind == "resource":
            return fnmatchcase((finding.resource_id or "").lower(), self.pattern)
        value = (finding.tags or {}).get(self.tag_key)
        return value is not None and fnmatchcase(value, self.pattern)


def parse_rule(text: str) -> Rule:
    raw = (text or "").strip()
    kind, sep, rest = raw.partition(":")
    kind = kind.strip().lower()
    rest = rest.strip()
    if not sep or kind not in _KINDS or not rest:
        raise ScopeRuleError(f"invalid exclusion rule {raw!r}: expected rg:<glob>, resource:<glob> or tag:<key>=<glob>")
    if kind == "tag":
        key, eq, value = rest.partition("=")
        if not eq or not key.strip() or not value.strip():
            raise ScopeRuleError(f"invalid tag rule {raw!r}: expected tag:<key>=<value-glob>")
        return Rule("tag", value.strip().lower(), key.strip().lower())
    return Rule(kind, rest.lower())


def load_rules_file(path: Path) -> list[Rule]:
    rules = []
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            rules.append(parse_rule(line))
    return rules


@dataclass
class ScopeResult:
    kept: list[Finding]
    excluded: list[Finding]
    hits: dict = field(default_factory=dict)

    def summary(self, rules: list[Rule]) -> dict:
        return {
            "exclusion_rules": [r.text for r in rules],
            "excluded_findings": len(self.excluded),
            "excluded_by_rule": {r.text: self.hits.get(r.text, 0) for r in rules},
            "tag_rules_apply_to": "EC2, RDS and Azure resources only (other findings carry no tags)",
        }


def apply_scope(findings: list[Finding], rules: list[Rule]) -> ScopeResult:
    """Split findings into kept / excluded. The first matching rule is credited."""
    kept, excluded, hits = [], [], {}
    for f in findings:
        rule = next((r for r in rules if r.matches(f)), None)
        if rule is None:
            kept.append(f)
        else:
            excluded.append(f)
            hits[rule.text] = hits.get(rule.text, 0) + 1
    return ScopeResult(kept, excluded, hits)
