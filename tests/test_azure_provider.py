from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from azure.core.exceptions import ClientAuthenticationError, ResourceNotFoundError

from audit.findings import Category, Severity
from audit.providers.azure import AzureConfigError, AzureProvider, _get_subscription_id


def _provider() -> AzureProvider:
    return AzureProvider(credential=MagicMock(), subscription_id="11111111-2222-3333-4444-555555555555")


class TestGetSubscriptionId:
    def test_env_var_wins(self):
        with patch.dict("os.environ", {"AZURE_SUBSCRIPTION_ID": "sub-from-env"}, clear=True):
            assert _get_subscription_id() == "sub-from-env"

    def test_falls_back_to_az_cli(self):
        fake_result = SimpleNamespace(stdout="sub-from-cli\n")
        with patch.dict("os.environ", {}, clear=True), \
             patch("subprocess.run", return_value=fake_result):
            assert _get_subscription_id() == "sub-from-cli"

    def test_raises_clear_error_when_neither_available(self):
        with patch.dict("os.environ", {}, clear=True), \
             patch("subprocess.run", side_effect=FileNotFoundError()):
            with pytest.raises(AzureConfigError, match="az login"):
                _get_subscription_id()


class TestCollectGracefulFailure:
    def test_one_failing_collector_does_not_crash_the_scan(self):
        provider = _provider()
        provider._collect_cost_management = MagicMock(side_effect=RuntimeError("boom"))
        provider._collect_cost_management.__name__ = "_collect_cost_management"
        provider._collect_advisor = MagicMock(return_value=[])
        provider._collect_vms = MagicMock(return_value=[])
        provider._collect_unattached_disks = MagicMock(return_value=[])
        provider._collect_storage_accounts = MagicMock(return_value=[])
        provider._collect_storage_secure_transfer = MagicMock(return_value=[])
        provider._collect_storage_public_access = MagicMock(return_value=[])
        provider._collect_nsg_open_management_ports = MagicMock(return_value=[])
        provider._collect_security_center = MagicMock(return_value=[])
        provider._collect_empty_resource_groups = MagicMock(return_value=[])

        findings = provider.collect()

        assert len(findings) == 1
        assert findings[0].category == Category.COMPLIANCE

    def test_auth_failure_produces_a_clear_note(self):
        provider = _provider()
        provider._collect_cost_management = MagicMock(
            side_effect=ClientAuthenticationError("no token")
        )
        provider._collect_cost_management.__name__ = "_collect_cost_management"
        provider._collect_advisor = MagicMock(return_value=[])
        provider._collect_vms = MagicMock(return_value=[])
        provider._collect_unattached_disks = MagicMock(return_value=[])
        provider._collect_storage_accounts = MagicMock(return_value=[])
        provider._collect_storage_secure_transfer = MagicMock(return_value=[])
        provider._collect_storage_public_access = MagicMock(return_value=[])
        provider._collect_nsg_open_management_ports = MagicMock(return_value=[])
        provider._collect_security_center = MagicMock(return_value=[])
        provider._collect_empty_resource_groups = MagicMock(return_value=[])

        findings = provider.collect()

        assert len(findings) == 1
        assert "az login" in findings[0].description


class TestVMs:
    def _vm(self, power_state: str, vm_type="virtualMachines"):
        instance_view = SimpleNamespace(statuses=[SimpleNamespace(code=f"PowerState/{power_state}")])
        storage_profile = SimpleNamespace(
            os_disk=SimpleNamespace(disk_size_gb=30),
            data_disks=[SimpleNamespace(disk_size_gb=50)],
        )
        properties = SimpleNamespace(instance_view=instance_view, storage_profile=storage_profile)
        return SimpleNamespace(id="/subscriptions/x/resourceGroups/y/providers/Microsoft.Compute/virtualMachines/vm1", name="vm1", properties=properties)

    def test_deallocated_vm_flagged_with_disk_estimate(self):
        provider = _provider()
        vm = self._vm("deallocated")
        findings = provider._check_vm(vm, MagicMock(), MagicMock())
        assert len(findings) == 1
        assert findings[0].estimated_monthly_waste_usd == 4.0  # 80GB * 0.05

    def test_underutilized_running_vm_flagged(self):
        provider = _provider()
        vm = self._vm("running")
        monitor = MagicMock()
        metric = SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(average=1.0), SimpleNamespace(average=2.0)])])
        monitor.metrics.list.return_value = SimpleNamespace(value=[metric])
        findings = provider._check_vm(vm, MagicMock(), monitor)
        assert len(findings) == 1
        assert "Underutilized" in findings[0].title

    def test_busy_running_vm_not_flagged(self):
        provider = _provider()
        vm = self._vm("running")
        monitor = MagicMock()
        metric = SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(average=55.0)])])
        monitor.metrics.list.return_value = SimpleNamespace(value=[metric])
        findings = provider._check_vm(vm, MagicMock(), monitor)
        assert findings == []


class TestUnattachedDisks:
    def test_unattached_disk_flagged(self):
        provider = _provider()
        compute = MagicMock()
        disk = SimpleNamespace(
            id="/subscriptions/x/resourceGroups/y/providers/Microsoft.Compute/disks/disk1",
            name="disk1",
            managed_by=None,
            properties=SimpleNamespace(disk_size_gb=100),
        )
        compute.disks.list.return_value = [disk]
        with patch("audit.providers.azure.ComputeManagementClient", return_value=compute):
            findings = provider._collect_unattached_disks()
        assert len(findings) == 1
        assert findings[0].estimated_monthly_waste_usd == 5.0

    def test_attached_disk_not_flagged(self):
        provider = _provider()
        compute = MagicMock()
        disk = SimpleNamespace(id="disk2", name="disk2", managed_by="some-vm-id", properties=SimpleNamespace(disk_size_gb=100))
        compute.disks.list.return_value = [disk]
        with patch("audit.providers.azure.ComputeManagementClient", return_value=compute):
            findings = provider._collect_unattached_disks()
        assert findings == []


class TestStorageAccounts:
    def test_no_management_policy_flagged(self):
        provider = _provider()
        storage = MagicMock()
        account = SimpleNamespace(id="/subscriptions/x/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1", name="acct1")
        storage.storage_accounts.list.return_value = [account]
        storage.management_policies.get.side_effect = ResourceNotFoundError("not found")
        with patch("audit.providers.azure.StorageManagementClient", return_value=storage):
            findings = provider._collect_storage_accounts()
        assert len(findings) == 1
        assert "lifecycle" in findings[0].title.lower()

    def test_with_management_policy_not_flagged(self):
        provider = _provider()
        storage = MagicMock()
        account = SimpleNamespace(id="/subscriptions/x/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct2", name="acct2")
        storage.storage_accounts.list.return_value = [account]
        storage.management_policies.get.return_value = SimpleNamespace()
        with patch("audit.providers.azure.StorageManagementClient", return_value=storage):
            findings = provider._collect_storage_accounts()
        assert findings == []


class TestStorageSecureTransfer:
    def test_https_only_disabled_flagged(self):
        provider = _provider()
        storage = MagicMock()
        account = SimpleNamespace(
            id="/subscriptions/x/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1",
            name="acct1",
            properties=SimpleNamespace(enable_https_traffic_only=False, allow_blob_public_access=False),
        )
        storage.storage_accounts.list.return_value = [account]
        with patch("audit.providers.azure.StorageManagementClient", return_value=storage):
            findings = provider._collect_storage_secure_transfer()
        assert len(findings) == 1
        assert "CIS 4.1" in findings[0].title

    def test_https_only_enabled_not_flagged(self):
        provider = _provider()
        storage = MagicMock()
        account = SimpleNamespace(
            id="acct2",
            name="acct2",
            properties=SimpleNamespace(enable_https_traffic_only=True, allow_blob_public_access=False),
        )
        storage.storage_accounts.list.return_value = [account]
        with patch("audit.providers.azure.StorageManagementClient", return_value=storage):
            findings = provider._collect_storage_secure_transfer()
        assert findings == []


class TestStoragePublicAccess:
    def test_public_blob_access_allowed_flagged(self):
        provider = _provider()
        storage = MagicMock()
        account = SimpleNamespace(
            id="/subscriptions/x/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1",
            name="acct1",
            properties=SimpleNamespace(enable_https_traffic_only=True, allow_blob_public_access=True),
        )
        storage.storage_accounts.list.return_value = [account]
        with patch("audit.providers.azure.StorageManagementClient", return_value=storage):
            findings = provider._collect_storage_public_access()
        assert len(findings) == 1
        assert "CIS 4.17" in findings[0].title

    def test_public_blob_access_disabled_not_flagged(self):
        provider = _provider()
        storage = MagicMock()
        account = SimpleNamespace(
            id="acct2",
            name="acct2",
            properties=SimpleNamespace(enable_https_traffic_only=True, allow_blob_public_access=False),
        )
        storage.storage_accounts.list.return_value = [account]
        with patch("audit.providers.azure.StorageManagementClient", return_value=storage):
            findings = provider._collect_storage_public_access()
        assert findings == []


class TestNsgOpenManagementPorts:
    def _rule(self, access="Allow", direction="Inbound", source="*", dest_port="3389"):
        return SimpleNamespace(
            properties=SimpleNamespace(
                access=access,
                direction=direction,
                source_address_prefix=source,
                source_address_prefixes=None,
                destination_port_range=dest_port,
                destination_port_ranges=None,
            )
        )

    def _nsg(self, rules):
        return SimpleNamespace(id="/subscriptions/x/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1", name="nsg1", security_rules=rules)

    def test_rdp_open_to_internet_flagged(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [self._nsg([self._rule(dest_port="3389")])]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert len(findings) == 1
        assert "CIS 7.1" in findings[0].title

    def test_ssh_open_to_internet_flagged(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [self._nsg([self._rule(dest_port="22")])]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert len(findings) == 1
        assert "CIS 7.2" in findings[0].title

    def test_wildcard_port_range_flagged_for_both(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [self._nsg([self._rule(dest_port="*")])]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert len(findings) == 2

    def test_port_range_covering_target_flagged(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [self._nsg([self._rule(dest_port="3300-3400")])]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert len(findings) == 1
        assert "CIS 7.1" in findings[0].title

    def test_restricted_source_not_flagged(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [
            self._nsg([self._rule(source="10.0.0.0/8", dest_port="3389")])
        ]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert findings == []

    def test_deny_rule_not_flagged(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [
            self._nsg([self._rule(access="Deny", dest_port="3389")])
        ]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert findings == []

    def test_other_port_not_flagged(self):
        provider = _provider()
        network = MagicMock()
        network.network_security_groups.list_all.return_value = [self._nsg([self._rule(dest_port="443")])]
        with patch("audit.providers.azure.NetworkManagementClient", return_value=network):
            findings = provider._collect_nsg_open_management_ports()
        assert findings == []


class TestResourceGroupFromId:
    def test_parses_resource_group(self):
        provider = _provider()
        rg = provider._resource_group_from_id(
            "/subscriptions/x/resourceGroups/my-rg/providers/Microsoft.Storage/storageAccounts/acct1"
        )
        assert rg == "my-rg"

    def test_none_when_missing(self):
        provider = _provider()
        assert provider._resource_group_from_id(None) is None
        assert provider._resource_group_from_id("not-a-resource-id") is None


class TestEmptyResourceGroups:
    def test_empty_rg_flagged(self):
        provider = _provider()
        client = MagicMock()
        client.resource_groups.list.return_value = [SimpleNamespace(id="/subscriptions/x/resourceGroups/empty-rg", name="empty-rg")]
        client.resources.list_by_resource_group.return_value = []
        with patch("audit.providers.azure.ResourceManagementClient", return_value=client):
            findings = provider._collect_empty_resource_groups()
        assert len(findings) == 1

    def test_non_empty_rg_not_flagged(self):
        provider = _provider()
        client = MagicMock()
        client.resource_groups.list.return_value = [SimpleNamespace(id="/subscriptions/x/resourceGroups/busy-rg", name="busy-rg")]
        client.resources.list_by_resource_group.return_value = [SimpleNamespace(id="something")]
        with patch("audit.providers.azure.ResourceManagementClient", return_value=client):
            findings = provider._collect_empty_resource_groups()
        assert findings == []


class TestSecurityCenter:
    def test_high_unhealthy_assessment_flagged(self):
        provider = _provider()
        client = MagicMock()
        assessment = SimpleNamespace(
            id="assessment-1",
            status=SimpleNamespace(code="Unhealthy"),
            metadata=SimpleNamespace(severity="High", display_name="Enable disk encryption", description="desc", remediation_description="fix it"),
        )
        client.assessments.list.return_value = [assessment]
        with patch("audit.providers.azure.SecurityCenter", return_value=client):
            findings = provider._collect_security_center()
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_healthy_assessment_not_flagged(self):
        provider = _provider()
        client = MagicMock()
        assessment = SimpleNamespace(
            id="assessment-2",
            status=SimpleNamespace(code="Healthy"),
            metadata=SimpleNamespace(severity="High", display_name="x", description="", remediation_description=""),
        )
        client.assessments.list.return_value = [assessment]
        with patch("audit.providers.azure.SecurityCenter", return_value=client):
            findings = provider._collect_security_center()
        assert findings == []


class TestAdvisor:
    def test_cost_and_security_recommendations_mapped(self):
        provider = _provider()
        client = MagicMock()

        def list_side_effect(filter):
            if "Cost" in filter:
                return [
                    SimpleNamespace(
                        id="rec-1",
                        impact="High",
                        impacted_field="Microsoft.Compute/virtualMachines",
                        impacted_value="vm1",
                        short_description=SimpleNamespace(problem="Right-size VM", solution="Resize to a smaller SKU"),
                    )
                ]
            return [
                SimpleNamespace(
                    id="rec-2",
                    impact="Medium",
                    impacted_field="Microsoft.Storage/storageAccounts",
                    impacted_value="acct1",
                    short_description=SimpleNamespace(problem="Enable secure transfer", solution="Turn it on"),
                )
            ]

        client.recommendations.list.side_effect = list_side_effect
        with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
            findings = provider._collect_advisor()

        assert len(findings) == 2
        assert findings[0].category == Category.WASTE
        assert findings[0].severity == Severity.HIGH
        assert findings[1].category == Category.SECURITY
        assert findings[1].severity == Severity.MEDIUM
