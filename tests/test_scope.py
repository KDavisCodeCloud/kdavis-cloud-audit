import pytest

from audit.cli import main
from audit.findings import Category, Finding, Severity
from audit.scope import ScopeRuleError, apply_scope, load_rules_file, parse_rule

_RG_ID = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/RG-Live-Validation-01/providers/Microsoft.Compute/disks/d1"


def _f(resource_id, resource_type="managed_disk", tags=None):
    f = Finding(provider="azure", category=Category.WASTE, severity=Severity.MEDIUM, service="DISK",
                resource_type=resource_type, resource_id=resource_id, title="t", description="d", remediation="r")
    f.tags = tags or {}
    return f


class TestParse:
    @pytest.mark.parametrize("bad", ["", "rg", "rg:", "zone:x", "tag:purpose", "tag:=x", "tag:k="])
    def test_invalid_rules_raise(self, bad):
        with pytest.raises(ScopeRuleError):
            parse_rule(bad)

    def test_rules_file_ignores_comments(self, tmp_path):
        p = tmp_path / "scope.txt"
        p.write_text("# intake exclusions\nrg:rg-live-validation-*\n\ntag:Purpose=Live-Validation  # live test\n")
        assert [r.text for r in load_rules_file(p)] == ["rg:rg-live-validation-*", "tag:purpose=live-validation"]


class TestApply:
    def test_rg_glob_matches_arm_id_case_insensitively(self):
        res = apply_scope([_f(_RG_ID), _f("/subscriptions/x/resourceGroups/rg-prod/providers/a/b/c")],
                          [parse_rule("rg:rg-live-validation-*")])
        assert len(res.excluded) == 1 and len(res.kept) == 1

    def test_rg_rule_matches_resource_group_finding_itself(self):
        rg = _f("/subscriptions/x/resourceGroups/rg-live-validation-1", resource_type="resource_group")
        assert apply_scope([rg], [parse_rule("rg:rg-live-validation-*")]).excluded == [rg]

    def test_tag_rule_needs_tags(self):
        tagged = _f("i-0abc", "instance", {"purpose": "live-validation"})
        untagged = _f("i-0def", "instance")
        res = apply_scope([tagged, untagged], [parse_rule("tag:purpose=live-*")])
        assert res.excluded == [tagged] and res.kept == [untagged]

    def test_resource_glob_and_summary_counts(self):
        rules = [parse_rule("resource:i-0abc*"), parse_rule("rg:none")]
        res = apply_scope([_f("i-0abc1", "instance"), _f("i-0zzz", "instance")], rules)
        s = res.summary(rules)
        assert s["excluded_findings"] == 1
        assert s["excluded_by_rule"] == {"resource:i-0abc*": 1, "rg:none": 0}

    def test_no_rules_keeps_everything(self):
        fs = [_f(_RG_ID)]
        assert apply_scope(fs, []).kept == fs


class TestCli:
    def test_invalid_rule_fails_before_any_scan(self, tmp_path, capsys):
        assert main(["--provider", "aws", "--exclude-tag", "nokey", "--output", str(tmp_path)]) == 2
        assert "Scope exclusions not usable" in capsys.readouterr().err
        assert list(tmp_path.iterdir()) == []

    def test_scan_applies_exclusions_before_sanitizing(self, tmp_path, monkeypatch):
        import json
        from unittest.mock import patch

        kept, dropped = _f("/subscriptions/x/resourceGroups/rg-prod/providers/a/b/c"), _f(_RG_ID)
        with patch("audit.providers.azure.AzureProvider") as prov:
            prov.return_value.collect.return_value = [kept, dropped]
            assert main(["--provider", "azure", "--exclude-rg", "rg-live-validation-*", "--output", str(tmp_path)]) == 0
        report = json.loads(next(tmp_path.glob("findings_*.json")).read_text())
        assert report["summary"]["total_findings"] == 1
        assert report["scope"]["excluded_findings"] == 1
        assert "validation" not in json.dumps(report["findings"]).lower()
