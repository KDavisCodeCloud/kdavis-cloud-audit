from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from audit.findings import Category, Severity
from audit.providers.aws import AWSProvider


def _client_error(code: str, operation: str = "SomeOp") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "boom"}}, operation)


def _provider() -> AWSProvider:
    return AWSProvider(session=MagicMock())


class TestCollectGracefulFailure:
    def test_one_failing_collector_does_not_crash_the_scan(self):
        provider = _provider()
        provider._collect_cost_explorer = MagicMock(side_effect=_client_error("AccessDenied"))
        provider._collect_cost_explorer.__name__ = "_collect_cost_explorer"
        provider._collect_ec2 = MagicMock(return_value=[])
        provider._collect_rds = MagicMock(return_value=[])
        provider._collect_s3 = MagicMock(return_value=[])
        provider._collect_security_hub = MagicMock(return_value=[])
        provider._collect_iam = MagicMock(return_value=[])
        provider._collect_trusted_advisor = MagicMock(return_value=[])

        findings = provider.collect()

        assert len(findings) == 1
        assert findings[0].category == Category.COMPLIANCE
        assert "cost_explorer" in findings[0].title.lower()


class TestCostExplorer:
    def test_top_services_and_spike_detected(self):
        provider = _provider()
        ce = provider.session.client.return_value
        ce.get_cost_and_usage.return_value = {
            "ResultsByTime": [
                {
                    "TimePeriod": {"Start": "2026-08-01"},
                    "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "100.0"}}}],
                },
                {
                    "TimePeriod": {"Start": "2026-08-02"},
                    "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "200.0"}}}],
                },
            ]
        }

        findings = provider._collect_cost_explorer()

        titles = [f.title for f in findings]
        assert any("Top 5 services" in t for t in titles)
        assert any("Spend spike" in t for t in titles)

    def test_no_spike_when_flat_spend(self):
        provider = _provider()
        ce = provider.session.client.return_value
        ce.get_cost_and_usage.return_value = {
            "ResultsByTime": [
                {"TimePeriod": {"Start": "2026-08-01"}, "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "100.0"}}}]},
                {"TimePeriod": {"Start": "2026-08-02"}, "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "101.0"}}}]},
            ]
        }
        findings = provider._collect_cost_explorer()
        assert not any("Spend spike" in f.title for f in findings)


class TestEC2:
    def test_stopped_instance_flagged_with_ebs_estimate(self):
        provider = _provider()
        instance = {
            "InstanceId": "i-0a1b2c3d4e",
            "State": {"Name": "stopped"},
            "InstanceType": "m5.large",
            "StateTransitionReason": "User initiated (2026-01-01 10:00:00 GMT)",
            "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-123"}}],
        }
        ec2 = MagicMock()
        ec2.describe_volumes.return_value = {"Volumes": [{"Size": 100}]}
        cloudwatch = MagicMock()

        findings = provider._check_ec2_instance(instance, ec2, cloudwatch)

        assert len(findings) == 1
        assert findings[0].resource_id == "i-0a1b2c3d4e"
        assert findings[0].estimated_monthly_waste_usd == 8.0  # 100GB * 0.08

    def test_recently_stopped_instance_not_flagged(self):
        provider = _provider()
        recent = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        instance = {
            "InstanceId": "i-recent",
            "State": {"Name": "stopped"},
            "InstanceType": "m5.large",
            "StateTransitionReason": f"User initiated ({recent} GMT)",
            "BlockDeviceMappings": [],
        }
        findings = provider._check_ec2_instance(instance, MagicMock(), MagicMock())
        assert findings == []

    def test_underutilized_t3_instance_flagged(self):
        provider = _provider()
        instance = {
            "InstanceId": "i-t3",
            "State": {"Name": "running"},
            "InstanceType": "t3.medium",
        }
        cloudwatch = MagicMock()
        cloudwatch.get_metric_statistics.return_value = {
            "Datapoints": [{"Average": 2.0}, {"Average": 1.0}]
        }
        findings = provider._check_ec2_instance(instance, MagicMock(), cloudwatch)
        assert len(findings) == 1
        assert "Underutilized" in findings[0].title

    def test_busy_t3_instance_not_flagged(self):
        provider = _provider()
        instance = {
            "InstanceId": "i-t3busy",
            "State": {"Name": "running"},
            "InstanceType": "t3.medium",
        }
        cloudwatch = MagicMock()
        cloudwatch.get_metric_statistics.return_value = {"Datapoints": [{"Average": 40.0}]}
        findings = provider._check_ec2_instance(instance, MagicMock(), cloudwatch)
        assert findings == []

    def test_non_burstable_running_instance_not_checked_for_cpu(self):
        provider = _provider()
        instance = {"InstanceId": "i-m5", "State": {"Name": "running"}, "InstanceType": "m5.large"}
        findings = provider._check_ec2_instance(instance, MagicMock(), MagicMock())
        assert findings == []


class TestRDS:
    def test_stopped_db_flagged(self):
        provider = _provider()
        db = {"DBInstanceIdentifier": "db-1", "DBInstanceStatus": "stopped", "MultiAZ": False, "TagList": []}
        findings = provider._check_rds_instance(db, MagicMock())
        assert len(findings) == 1
        assert "Stopped RDS" in findings[0].title

    def test_multi_az_on_dev_tagged_db_flagged(self):
        provider = _provider()
        db = {
            "DBInstanceIdentifier": "db-2",
            "DBInstanceStatus": "available",
            "MultiAZ": True,
            "TagList": [{"Key": "Environment", "Value": "dev"}],
        }
        findings = provider._check_rds_instance(db, MagicMock())
        assert len(findings) == 1
        assert "Multi-AZ" in findings[0].title

    def test_multi_az_on_prod_not_flagged(self):
        provider = _provider()
        db = {
            "DBInstanceIdentifier": "db-3",
            "DBInstanceStatus": "available",
            "MultiAZ": True,
            "TagList": [{"Key": "Environment", "Value": "production"}],
        }
        findings = provider._check_rds_instance(db, MagicMock())
        assert findings == []


class TestS3:
    def test_no_lifecycle_and_large_bucket_flagged(self):
        provider = _provider()
        s3 = MagicMock()
        s3.get_bucket_lifecycle_configuration.side_effect = _client_error("NoSuchLifecycleConfiguration")
        s3.get_bucket_versioning.return_value = {}
        cloudwatch = MagicMock()
        cloudwatch.get_metric_statistics.return_value = {"Datapoints": [{"Average": 5 * 1024**3}]}

        findings = provider._check_s3_bucket("my-bucket", s3, cloudwatch)

        assert any("lifecycle" in f.title.lower() for f in findings)

    def test_small_bucket_without_lifecycle_not_flagged(self):
        provider = _provider()
        s3 = MagicMock()
        s3.get_bucket_lifecycle_configuration.side_effect = _client_error("NoSuchLifecycleConfiguration")
        s3.get_bucket_versioning.return_value = {}
        cloudwatch = MagicMock()
        cloudwatch.get_metric_statistics.return_value = {"Datapoints": [{"Average": 0.1 * 1024**3}]}

        findings = provider._check_s3_bucket("small-bucket", s3, cloudwatch)
        assert findings == []

    def test_versioning_without_expiry_flagged(self):
        provider = _provider()
        s3 = MagicMock()
        s3.get_bucket_lifecycle_configuration.return_value = {"Rules": [{"ID": "r1", "Status": "Enabled"}]}
        s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
        cloudwatch = MagicMock()
        cloudwatch.get_metric_statistics.return_value = {"Datapoints": []}

        findings = provider._check_s3_bucket("versioned-bucket", s3, cloudwatch)
        assert any("expiry" in f.title.lower() for f in findings)

    def test_versioning_with_expiry_not_flagged(self):
        provider = _provider()
        s3 = MagicMock()
        s3.get_bucket_lifecycle_configuration.return_value = {
            "Rules": [{"ID": "r1", "Status": "Enabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 30}}]
        }
        s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
        cloudwatch = MagicMock()
        cloudwatch.get_metric_statistics.return_value = {"Datapoints": [{"Average": 0.1 * 1024**3}]}

        findings = provider._check_s3_bucket("versioned-bucket-2", s3, cloudwatch)
        assert findings == []


class TestSecurityHub:
    def test_not_enabled_produces_one_note(self):
        provider = _provider()
        securityhub = provider.session.client.return_value
        securityhub.get_findings.side_effect = _client_error("InvalidAccessException")

        findings = provider._collect_security_hub()

        assert len(findings) == 1
        assert "not enabled" in findings[0].title.lower()

    def test_high_severity_findings_mapped(self):
        provider = _provider()
        securityhub = provider.session.client.return_value
        securityhub.get_findings.return_value = {
            "Findings": [
                {
                    "Id": "finding-1",
                    "Title": "Exposed security group",
                    "Description": "0.0.0.0/0 open on port 22",
                    "Severity": {"Label": "CRITICAL"},
                    "Remediation": {"Recommendation": {"Text": "Restrict the security group."}},
                }
            ]
        }

        findings = provider._collect_security_hub()

        assert len(findings) == 1
        assert findings[0].category == Category.SECURITY
        assert findings[0].severity == Severity.HIGH

    def test_unexpected_error_propagates(self):
        provider = _provider()
        securityhub = provider.session.client.return_value
        securityhub.get_findings.side_effect = _client_error("ThrottlingException")

        with pytest.raises(ClientError):
            provider._collect_security_hub()


class TestIAM:
    def test_root_without_mfa_flagged(self):
        provider = _provider()
        iam = provider.session.client.return_value
        iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}}
        iam.get_paginator.return_value.paginate.return_value = [{"Users": []}]

        findings = provider._collect_iam()

        assert any("Root account has no MFA" in f.title for f in findings)

    def test_root_with_access_keys_flagged(self):
        provider = _provider()
        iam = provider.session.client.return_value
        iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}}
        iam.get_paginator.return_value.paginate.return_value = [{"Users": []}]

        findings = provider._collect_iam()

        assert any("access keys" in f.title.lower() for f in findings)

    def test_user_without_mfa_and_stale_key_flagged(self):
        provider = _provider()
        iam = MagicMock()
        iam.list_mfa_devices.return_value = {"MFADevices": []}
        old_date = datetime.now(timezone.utc) - timedelta(days=200)
        iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [{"AccessKeyId": "AKIATEST", "CreateDate": old_date}]
        }

        findings = provider._check_iam_user({"UserName": "jdoe"}, iam)

        assert any("no MFA" in f.title for f in findings)
        assert any("not rotated" in f.title for f in findings)

    def test_user_with_mfa_and_fresh_key_clean(self):
        provider = _provider()
        iam = MagicMock()
        iam.list_mfa_devices.return_value = {"MFADevices": [{"SerialNumber": "x"}]}
        iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [{"AccessKeyId": "AKIATEST", "CreateDate": datetime.now(timezone.utc)}]
        }

        findings = provider._check_iam_user({"UserName": "jdoe"}, iam)
        assert findings == []

    # Rehearsal 2026-12-21 false positives (R2-2): programmatic-only users and
    # inactive keys must not be reported.
    def test_user_without_console_password_not_flagged_for_mfa(self):
        provider = _provider()
        iam = MagicMock()
        iam.list_mfa_devices.return_value = {"MFADevices": []}
        iam.get_login_profile.side_effect = ClientError({"Error": {"Code": "NoSuchEntity"}}, "GetLoginProfile")
        iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

        assert provider._check_iam_user({"UserName": "ci-bot"}, iam) == []

    def test_console_user_without_mfa_flagged_as_verified(self):
        provider = _provider()
        iam = MagicMock()
        iam.list_mfa_devices.return_value = {"MFADevices": []}
        iam.get_login_profile.return_value = {"LoginProfile": {"UserName": "jdoe"}}
        iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

        findings = provider._check_iam_user({"UserName": "jdoe"}, iam)
        assert [f.title for f in findings] == ["User has no MFA device"]

    def test_unreadable_login_profile_flags_with_verify_note(self):
        provider = _provider()
        iam = MagicMock()
        iam.list_mfa_devices.return_value = {"MFADevices": []}
        iam.get_login_profile.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetLoginProfile")
        iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

        findings = provider._check_iam_user({"UserName": "jdoe"}, iam)
        assert len(findings) == 1
        assert "not verified" in findings[0].title
        assert "credential report" in findings[0].description

    def test_inactive_old_key_not_flagged(self):
        provider = _provider()
        iam = MagicMock()
        iam.list_mfa_devices.return_value = {"MFADevices": [{"SerialNumber": "x"}]}
        old = datetime.now(timezone.utc) - timedelta(days=344)
        iam.list_access_keys.return_value = {"AccessKeyMetadata": [
            {"AccessKeyId": "AKIAOLDINACTIVE00001", "CreateDate": old, "Status": "Inactive"},
            {"AccessKeyId": "AKIAOLDACTIVE0000002", "CreateDate": old, "Status": "Active"},
        ]}

        findings = provider._check_iam_user({"UserName": "jdoe"}, iam)
        assert [f.resource_id for f in findings] == ["AKIAOLDACTIVE0000002"]
        assert findings[0].title.startswith("Active access key not rotated")

    def test_ec2_and_rds_findings_carry_tags_for_scope_filter(self):
        provider = _provider()
        db = {"DBInstanceIdentifier": "db1", "DBInstanceStatus": "stopped", "MultiAZ": False,
              "TagList": [{"Key": "Purpose", "Value": "Live-Validation"}]}
        findings = provider._check_rds_instance(db, MagicMock())
        assert findings and findings[0].tags == {"purpose": "live-validation"}
        assert "tags" not in findings[0].to_dict()


class TestTrustedAdvisor:
    def test_subscription_required_produces_one_note(self):
        provider = _provider()
        support = provider.session.client.return_value
        support.describe_trusted_advisor_checks.side_effect = _client_error("SubscriptionRequiredException")

        findings = provider._collect_trusted_advisor()

        assert len(findings) == 1
        assert "not available" in findings[0].title.lower()

    def test_warning_check_flagged(self):
        provider = _provider()
        support = provider.session.client.return_value
        support.describe_trusted_advisor_checks.return_value = {
            "checks": [{"id": "check-1", "name": "Low utilization EC2", "category": "cost_optimizing"}]
        }
        support.describe_trusted_advisor_check_result.return_value = {"result": {"status": "warning"}}

        findings = provider._collect_trusted_advisor()

        assert len(findings) == 1
        assert findings[0].category == Category.WASTE

    def test_ok_check_not_flagged(self):
        provider = _provider()
        support = provider.session.client.return_value
        support.describe_trusted_advisor_checks.return_value = {
            "checks": [{"id": "check-1", "name": "Some check", "category": "security"}]
        }
        support.describe_trusted_advisor_check_result.return_value = {"result": {"status": "ok"}}

        findings = provider._collect_trusted_advisor()
        assert findings == []
