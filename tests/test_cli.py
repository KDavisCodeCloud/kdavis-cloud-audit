import json
from unittest.mock import MagicMock, patch

import pytest

from audit.cli import main
from audit.findings import Category, Finding, Severity


def _fake_findings():
    return [
        Finding(
            provider="aws",
            category=Category.WASTE,
            severity=Severity.HIGH,
            service="EC2",
            resource_type="instance",
            resource_id="i-0a1b2c3d4e",
            title="Stopped instance",
            description="d",
            remediation="r",
            estimated_monthly_waste_usd=50.0,
        )
    ]


class TestDryRun:
    def test_dry_run_aws_makes_no_calls_and_writes_nothing(self, tmp_path, capsys):
        exit_code = main(["--provider", "aws", "--dry-run", "--output", str(tmp_path)])
        captured = capsys.readouterr()
        assert exit_code == 0
        assert "dry-run" in captured.out
        assert list(tmp_path.iterdir()) == []

    def test_dry_run_azure_lists_its_own_plan(self, tmp_path, capsys):
        exit_code = main(["--provider", "azure", "--dry-run", "--output", str(tmp_path)])
        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Cost Management" in captured.out
        assert list(tmp_path.iterdir()) == []


class TestAzureConfigError:
    def test_no_subscription_available_fails_clearly_before_writing(self, tmp_path, capsys):
        from audit.providers.azure import AzureConfigError

        with patch("audit.providers.azure.AzureProvider", side_effect=AzureConfigError("Run `az login`.")):
            exit_code = main(["--provider", "azure", "--output", str(tmp_path)])
        captured = capsys.readouterr()
        assert exit_code == 1
        assert "az login" in captured.err
        assert list(tmp_path.iterdir()) == []


class TestSubmitWithoutConfig:
    def test_submit_without_env_vars_fails_before_scanning(self, tmp_path, capsys):
        with patch.dict("os.environ", {}, clear=True):
            exit_code = main(["--provider", "aws", "--submit", "--output", str(tmp_path)])
        captured = capsys.readouterr()
        assert exit_code == 1
        assert "CLOUD_DECODED_API_URL" in captured.err
        assert list(tmp_path.iterdir()) == []


class TestFullScan:
    def test_scan_writes_reports_and_prints_summary(self, tmp_path, capsys):
        with patch("audit.providers.aws.AWSProvider") as MockProvider:
            MockProvider.return_value.collect.return_value = _fake_findings()
            exit_code = main(["--provider", "aws", "--output", str(tmp_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Total findings: 1" in captured.out
        assert "Top findings" in captured.out

        json_files = list(tmp_path.glob("findings_*.json"))
        pdf_files = list(tmp_path.glob("findings_report_*.pdf"))
        assert len(json_files) == 1
        assert len(pdf_files) == 1

        report = json.loads(json_files[0].read_text())
        assert report["provider"] == "aws"
        assert report["findings"][0]["resource_id"] == "i-REDACTED"  # sanitized before writing

    def test_azure_scan_writes_reports_with_correct_provider_label(self, tmp_path, capsys):
        azure_finding = Finding(
            provider="azure",
            category=Category.WASTE,
            severity=Severity.MEDIUM,
            service="VM",
            resource_type="virtual_machine",
            resource_id="/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1",
            title="Deallocated VM",
            description="d",
            remediation="r",
            estimated_monthly_waste_usd=10.0,
        )
        with patch("audit.providers.azure.AzureProvider") as MockProvider:
            MockProvider.return_value.collect.return_value = [azure_finding]
            exit_code = main(["--provider", "azure", "--output", str(tmp_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Total findings: 1" in captured.out

        json_files = list(tmp_path.glob("findings_*.json"))
        report = json.loads(json_files[0].read_text())
        assert report["provider"] == "azure"
        assert "AZURE-RESOURCE-REDACTED" in report["findings"][0]["resource_id"]

    def test_submit_success_path(self, tmp_path, capsys):
        env = {"CLOUD_DECODED_API_URL": "https://api.example.com", "CLOUD_DECODED_API_KEY": "key123"}
        response_body = json.dumps(
            {
                "audit_id": "abc-123",
                "status": "ready",
                "analysis_error": None,
                "items": [
                    {"severity": "HIGH", "title": "Enforce MFA", "estimated_monthly_waste_usd": 0.0},
                ],
            }
        ).encode("utf-8")
        fake_response = MagicMock()
        fake_response.status = 201
        fake_response.read.return_value = response_body
        fake_response.__enter__.return_value = fake_response
        with patch.dict("os.environ", env, clear=True), \
             patch("audit.providers.aws.AWSProvider") as MockProvider, \
             patch("urllib.request.urlopen", return_value=fake_response) as mock_urlopen:
            MockProvider.return_value.collect.return_value = _fake_findings()
            exit_code = main(["--provider", "aws", "--output", str(tmp_path), "--submit"])

        assert exit_code == 0
        mock_urlopen.assert_called_once()
        sent_request = mock_urlopen.call_args.args[0]
        assert sent_request.get_header("X-workspace-token") == "key123"
        assert sent_request.get_header("Authorization") is None

        captured = capsys.readouterr()
        assert "audit_id abc-123" in captured.out
        assert "Enforce MFA" in captured.out

    def test_submit_failure_reported_not_swallowed(self, tmp_path, capsys):
        import urllib.error

        env = {"CLOUD_DECODED_API_URL": "https://api.example.com", "CLOUD_DECODED_API_KEY": "key123"}
        with patch.dict("os.environ", env, clear=True), \
             patch("audit.providers.aws.AWSProvider") as MockProvider, \
             patch("urllib.request.urlopen", side_effect=urllib.error.URLError("no route")):
            MockProvider.return_value.collect.return_value = _fake_findings()
            exit_code = main(["--provider", "aws", "--output", str(tmp_path), "--submit"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Submission failed" in captured.err
