from audit.findings import Category, Finding, Severity
from audit.sanitizer import (
    sanitize_finding,
    sanitize_findings,
    sanitize_resource_id,
    scrub_text,
)


class TestScrubText:
    def test_redacts_arn(self):
        text = "Role arn:aws:iam::123456789012:role/MyRole is unused"
        result = scrub_text(text)
        assert "123456789012" not in result
        assert "MyRole" not in result
        assert "ARN-REDACTED:iam:role" in result

    def test_redacts_account_id_outside_arn(self):
        result = scrub_text("Account 123456789012 has no MFA on root")
        assert "123456789012" not in result
        assert "ACCT-REDACTED" in result

    def test_redacts_access_key_id(self):
        result = scrub_text("Key AKIAABCDEFGHIJKLMNOP not rotated in 120 days")
        assert "AKIAABCDEFGHIJKLMNOP" not in result
        assert "KEY-REDACTED" in result

    def test_redacts_ipv4(self):
        result = scrub_text("Security group allows 203.0.113.42/32")
        assert "203.0.113.42" not in result
        assert "IP-REDACTED" in result

    def test_leaves_clean_text_untouched(self):
        text = "No lifecycle policy configured on this bucket."
        assert scrub_text(text) == text

    def test_empty_string_passthrough(self):
        assert scrub_text("") == ""

    def test_redacts_full_azure_resource_id(self):
        text = (
            "VM /subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/prod-rg/"
            "providers/Microsoft.Compute/virtualMachines/web-01 is deallocated"
        )
        result = scrub_text(text)
        assert "11111111-2222-3333-4444-555555555555" not in result
        assert "prod-rg" not in result
        assert "web-01" not in result
        assert "AZURE-RESOURCE-REDACTED:Microsoft.Compute:virtualMachines" in result

    def test_redacts_bare_subscription_path(self):
        result = scrub_text("Scope /subscriptions/11111111-2222-3333-4444-555555555555 has no Security Hub")
        assert "11111111-2222-3333-4444-555555555555" not in result
        assert "/subscriptions/SUB-REDACTED" in result

    def test_redacts_leftover_bare_guid_as_tenant(self):
        result = scrub_text("Tenant 11111111-2222-3333-4444-555555555555 has no Conditional Access policy")
        assert "11111111-2222-3333-4444-555555555555" not in result
        assert "TENANT-REDACTED" in result


class TestSanitizeResourceId:
    def test_ec2_instance_id_collapsed_to_prefix(self):
        assert sanitize_resource_id("instance", "i-0a1b2c3d4e") == "i-REDACTED"

    def test_security_group_id_collapsed_to_prefix(self):
        assert sanitize_resource_id("security_group", "sg-0a1b2c3d") == "sg-REDACTED"

    def test_bucket_name_without_pii_left_alone(self):
        assert sanitize_resource_id("bucket", "acme-build-artifacts") == "acme-build-artifacts"

    def test_bucket_name_with_email_redacted(self):
        assert sanitize_resource_id("bucket", "jane.doe@example.com-backups") == "BUCKET-REDACTED"

    def test_bucket_name_with_ssn_redacted(self):
        assert sanitize_resource_id("bucket", "export-123-45-6789") == "BUCKET-REDACTED"

    def test_non_prefixed_id_still_scrubbed_for_secrets(self):
        result = sanitize_resource_id("iam_role", "root-account-123456789012")
        assert "123456789012" not in result

    def test_empty_resource_id_passthrough(self):
        assert sanitize_resource_id("bucket", "") == ""

    def test_full_azure_vm_resource_id_collapsed(self):
        resource_id = (
            "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/prod-rg/"
            "providers/Microsoft.Compute/virtualMachines/web-01"
        )
        result = sanitize_resource_id("virtual_machine", resource_id)
        assert result == "AZURE-RESOURCE-REDACTED:Microsoft.Compute:virtualMachines"

    def test_resource_group_name_without_pii_left_alone(self):
        assert sanitize_resource_id("resource_group", "prod-networking-rg") == "prod-networking-rg"

    def test_resource_group_name_with_email_redacted(self):
        assert sanitize_resource_id("resource_group", "jane.doe@example.com-rg") == "RG-REDACTED"

    def test_storage_account_name_without_pii_left_alone(self):
        assert sanitize_resource_id("storage_account", "acmebuildartifacts") == "acmebuildartifacts"

    def test_storage_account_name_with_ssn_redacted(self):
        assert sanitize_resource_id("storage_account", "export123456789") == "export123456789"
        assert sanitize_resource_id("storage_account", "export-123-45-6789") == "STORAGE-REDACTED"

    def test_iam_username_always_redacted(self):
        # Real bug caught in the first live scan: a plain IAM username like
        # "KelvinDavis" matches none of the ARN/account/key/IP patterns and
        # isn't prefix-shaped like an EC2 resource ID, so it passed through
        # un-redacted. Usernames are identifying by definition -- always
        # redact regardless of whether they happen to look like PII.
        assert sanitize_resource_id("user", "KelvinDavis") == "USER-REDACTED"
        assert sanitize_resource_id("iam_user", "jdoe") == "USER-REDACTED"


class TestSanitizeFinding:
    def _finding(self, **overrides) -> Finding:
        defaults = dict(
            provider="aws",
            category=Category.SECURITY,
            severity=Severity.HIGH,
            service="IAM",
            resource_type="iam_role",
            resource_id="i-0a1b2c3d4e",
            title="Access key AKIAABCDEFGHIJKLMNOP not rotated",
            description="Account 123456789012 has a stale key.",
            remediation="Rotate the key referenced by arn:aws:iam::123456789012:user/svc",
        )
        defaults.update(overrides)
        return Finding(**defaults)

    def test_scrubs_every_text_field(self):
        f = sanitize_finding(self._finding())
        assert f.resource_id == "i-REDACTED"
        assert "AKIAABCDEFGHIJKLMNOP" not in f.title
        assert "123456789012" not in f.description
        assert "123456789012" not in f.remediation

    def test_preserves_non_text_fields(self):
        original = self._finding()
        f = sanitize_finding(original)
        assert f.severity == original.severity
        assert f.category == original.category
        assert f.estimated_monthly_waste_usd == original.estimated_monthly_waste_usd
        assert f.finding_id == original.finding_id

    def test_sanitize_findings_handles_a_list(self):
        results = sanitize_findings([self._finding(), self._finding(resource_id="sg-0a1b2c3d")])
        assert results[0].resource_id == "i-REDACTED"
        assert results[1].resource_id == "sg-REDACTED"

    def test_user_resource_type_redacted_in_finding(self):
        f = sanitize_finding(self._finding(resource_type="user", resource_id="KelvinDavis"))
        assert f.resource_id == "USER-REDACTED"
