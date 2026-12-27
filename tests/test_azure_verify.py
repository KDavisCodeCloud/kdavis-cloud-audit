"""Pass-through recommendation verification (O5 / registry row 20).

Regression for the O3 real-data scan (2026-12-26): Azure Advisor still listed
"deallocate stopped VM thdfv-vm-stopped" a day after the VM's resource group
was deleted, and the scan passed it through as actionable.

Covers the four owner-required cases -- deleted, changed (state no longer
matches), existing (still actionable), inaccessible (403/429/5xx/timeout) --
both against fakes and through the real azure-mgmt SDK clients with a fake
HTTP transport, so the 404/403 error mapping is the SDK's own.
"""

import io
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from azure.core.credentials import AccessToken
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError, ServiceRequestError
from azure.core.pipeline.transport import HttpTransport
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.resource.resources import ResourceManagementClient

from audit.findings import Category, Finding, Severity
from audit.providers import azure_verify as av
from audit.providers.azure import AzureProvider
from audit.sanitizer import sanitize_finding

SUB = "11111111-2222-3333-4444-555555555555"
RG = "rg-thd-finops-validation-20261222"
VM_ID = f"/subscriptions/{SUB}/resourcegroups/{RG}/providers/microsoft.compute/virtualmachines/thdfv-vm-stopped"
REC_NAME = "abababababababababababababababababababababababababababababababab"
REC_ID = f"{VM_ID}/providers/Microsoft.Advisor/recommendations/{REC_NAME}"
STOPPED_TYPE = "d8e33400-499d-427c-bb7e-db2c45c8461c"
PROBLEM = "(Preview) Review and deallocate stopped virtual machines to reduce compute charges"


def _http_error(status: int, code: str, cls=HttpResponseError):
    exc = cls(message=json.dumps({"error": {"code": code, "message": "x"}}))
    exc.status_code = status
    return exc


class FakeArm:
    """resources.get_by_id / resource_groups.get / providers.get + virtual_machines.instance_view."""

    def __init__(self, get=None, power_state="PowerState/stopped", view_error=None):
        self.calls = []
        self._get, self._power, self._view_error = get, power_state, view_error
        self.resources = SimpleNamespace(get_by_id=self._get_by_id)
        self.resource_groups = SimpleNamespace(get=lambda rg, **k: self._record("rg", rg))
        self.providers = SimpleNamespace(get=self._provider)
        self.virtual_machines = SimpleNamespace(instance_view=self._instance_view)

    def _record(self, *call):
        self.calls.append(call)
        return SimpleNamespace(id="x")

    def _get_by_id(self, rid, api_version, **kwargs):
        self.calls.append(("get", rid, api_version))
        assert "timeout" in kwargs and "read_timeout" in kwargs  # bounded per call
        if isinstance(self._get, Exception):
            raise self._get
        return SimpleNamespace(id=rid)

    def _provider(self, ns, **k):
        self.calls.append(("provider", ns))
        return SimpleNamespace(resource_types=[SimpleNamespace(resource_type="widgets",
                                                               api_versions=["2025-01-01-preview", "2024-02-01"])])

    def _instance_view(self, rg, name, **k):
        self.calls.append(("instanceView", rg, name))
        if self._view_error:
            raise self._view_error
        return SimpleNamespace(statuses=[SimpleNamespace(code="ProvisioningState/succeeded"),
                                         SimpleNamespace(code=self._power)])


def _verifier(arm: FakeArm, **kw) -> av.ResourceVerifier:
    return av.ResourceVerifier(SUB, lambda: arm, lambda: arm, **kw)


# ── Unit: the four required cases ───────────────────────────────────────

class TestDeleted:
    @pytest.mark.parametrize("code", ["ResourceNotFound", "ResourceGroupNotFound"])
    def test_confirmed_404_is_suppressed_as_deleted(self, code):
        v = _verifier(FakeArm(get=_http_error(404, code, ResourceNotFoundError))).verify(VM_ID, STOPPED_TYPE, PROBLEM)
        assert v.status == av.SUPPRESSED_DELETED and v.suppressed and not v.actionable
        assert code in v.reason

    def test_vm_deleted_between_get_and_instance_view_is_deleted(self):
        arm = FakeArm(view_error=_http_error(404, "ResourceNotFound", ResourceNotFoundError))
        assert _verifier(arm).verify(VM_ID, STOPPED_TYPE, PROBLEM).status == av.SUPPRESSED_DELETED


class TestChanged:
    @pytest.mark.parametrize("state", ["PowerState/deallocated", "PowerState/running"])
    def test_stopped_vm_advice_on_vm_no_longer_stopped_is_suppressed(self, state):
        v = _verifier(FakeArm(power_state=state)).verify(VM_ID, STOPPED_TYPE, PROBLEM)
        assert v.status == av.SUPPRESSED_STATE_CHANGED
        assert state in v.reason

    def test_rule_falls_back_to_problem_text_when_type_id_unknown(self):
        v = _verifier(FakeArm(power_state="PowerState/deallocated")).verify(VM_ID, "unknown-type", PROBLEM)
        assert v.status == av.SUPPRESSED_STATE_CHANGED

    def test_underutilized_vm_advice_needs_a_running_vm(self):
        v = _verifier(FakeArm(power_state="PowerState/deallocated")).verify(
            VM_ID, None, "Right-size or shutdown underutilized virtual machines")
        assert v.status == av.SUPPRESSED_STATE_CHANGED


class TestExisting:
    def test_stopped_vm_still_stopped_is_verified_and_actionable(self):
        arm = FakeArm(power_state="PowerState/stopped")
        v = _verifier(arm).verify(VM_ID, STOPPED_TYPE, PROBLEM)
        assert v.status == av.VERIFIED and v.actionable
        assert [c[0] for c in arm.calls] == ["get", "instanceView"]
        assert arm.calls[0][2] == "2024-07-01"

    def test_no_state_rule_means_existence_only(self):
        arm = FakeArm()
        v = _verifier(arm).verify(VM_ID, None, "Enable Soft Delete to protect your blob data")
        assert v.status == av.VERIFIED
        assert [c[0] for c in arm.calls] == ["get"]

    def test_subscription_scoped_rec_needs_no_lookup(self):
        arm = FakeArm()
        assert _verifier(arm).verify(f"/subscriptions/{SUB}").status == av.VERIFIED
        assert arm.calls == []

    def test_resource_group_id_uses_resource_groups_get(self):
        arm = FakeArm()
        assert _verifier(arm).verify(f"/subscriptions/{SUB}/resourceGroups/{RG}").status == av.VERIFIED
        assert arm.calls == [("rg", RG)]

    def test_unknown_type_resolves_stable_api_version_from_provider_metadata(self):
        arm = FakeArm()
        rid = f"/subscriptions/{SUB}/resourceGroups/{RG}/providers/Contoso.Things/widgets/w1"
        assert _verifier(arm).verify(rid).status == av.VERIFIED
        assert ("get", rid, "2024-02-01") in arm.calls


class TestInaccessible:
    @pytest.mark.parametrize("exc", [
        _http_error(403, "AuthorizationFailed"),
        _http_error(429, "TooManyRequests"),
        _http_error(500, "InternalServerError"),
        _http_error(503, "ServiceUnavailable"),
        ServiceRequestError("connection timed out"),
        TimeoutError(),
        _http_error(404, "NoRegisteredProviderFound", ResourceNotFoundError),
        _http_error(404, "InvalidResourceType", ResourceNotFoundError),
        _http_error(400, "InvalidApiVersionParameter"),
    ])
    def test_unavailable_inventory_is_unverified_never_deleted(self, exc):
        v = _verifier(FakeArm(get=exc)).verify(VM_ID, STOPPED_TYPE, PROBLEM)
        assert v.status == av.UNVERIFIED
        assert not v.actionable and not v.suppressed

    def test_instance_view_403_is_unverified(self):
        v = _verifier(FakeArm(view_error=_http_error(403, "AuthorizationFailed"))).verify(VM_ID, STOPPED_TYPE, PROBLEM)
        assert v.status == av.UNVERIFIED

    def test_no_resource_id_is_unverified(self):
        assert _verifier(FakeArm()).verify(None).status == av.UNVERIFIED

    def test_other_subscription_is_unverified(self):
        assert _verifier(FakeArm()).verify("/subscriptions/00000000-0000-0000-0000-000000000000").status == av.UNVERIFIED

    def test_lookup_budget_caps_fan_out_and_rest_is_unverified(self):
        arm = FakeArm()
        ver = _verifier(arm, max_lookups=2)
        ids = [f"/subscriptions/{SUB}/resourceGroups/{RG}/providers/Microsoft.Compute/disks/d{i}" for i in range(4)]
        out = [ver.verify(i).status for i in ids]
        assert out == [av.VERIFIED, av.VERIFIED, av.UNVERIFIED, av.UNVERIFIED]
        assert len(arm.calls) == 2

    def test_same_resource_is_looked_up_once(self):
        arm = FakeArm()
        ver = _verifier(arm)
        ver.verify(VM_ID, STOPPED_TYPE, PROBLEM)
        ver.verify(VM_ID, STOPPED_TYPE, PROBLEM)
        assert len(arm.calls) == 2  # one GET + one instanceView total


def test_target_resource_id_prefers_metadata_then_strips_rec_suffix():
    assert av.target_resource_id(REC_ID, VM_ID) == VM_ID
    assert av.target_resource_id(REC_ID, None) == VM_ID
    a = f"{VM_ID}/providers/Microsoft.Security/assessments/1195afff-c881-495e-9bc5-1486211ae03f"
    assert av.target_resource_id(a, None) == VM_ID
    assert av.target_resource_id("rec-1", None) is None


# ── Through the real SDK clients (fake HTTP transport) ──────────────────

class _Cred:
    def get_token(self, *scopes, **kw):
        return AccessToken("fake-token", 4102444800)


class _Transport(HttpTransport):
    """Serves canned ARM responses by path; records every request (method, path)."""

    def __init__(self, routes):
        self.routes, self.requests = routes, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def open(self):
        pass

    def close(self):
        pass

    def send(self, request, **kwargs):
        import requests
        from azure.core.rest._requests_basic import RestRequestsTransportResponse
        path = request.url.split("management.azure.com", 1)[-1].split("?", 1)[0]
        self.requests.append((request.method, path))
        status, body = next(((s, b) for p, (s, b) in self.routes.items() if path.lower().endswith(p.lower())), (500, {}))
        raw = requests.Response()
        raw.status_code = status
        raw.raw = io.BytesIO(json.dumps(body).encode())
        raw.headers["Content-Type"] = "application/json"
        resp = RestRequestsTransportResponse(request=request, internal_response=raw)
        resp.read()
        return resp


def _sdk_verifier(routes):
    t = _Transport(routes)
    kw = {"transport": t, "retry_total": 0}
    ver = av.ResourceVerifier(SUB, lambda: ResourceManagementClient(_Cred(), SUB, **kw),
                              lambda: ComputeManagementClient(_Cred(), SUB, **kw))
    return ver, t


class TestThroughSdk:
    def test_deleted_resource_group(self):
        ver, t = _sdk_verifier({"/thdfv-vm-stopped": (404, {"error": {"code": "ResourceGroupNotFound",
                                                                      "message": f"Resource group '{RG}' could not be found."}})})
        assert ver.verify(VM_ID, STOPPED_TYPE, PROBLEM).status == av.SUPPRESSED_DELETED
        assert {m for m, _ in t.requests} == {"GET"}

    def test_forbidden_is_unverified(self):
        ver, t = _sdk_verifier({"/thdfv-vm-stopped": (403, {"error": {"code": "AuthorizationFailed", "message": "no"}})})
        assert ver.verify(VM_ID, STOPPED_TYPE, PROBLEM).status == av.UNVERIFIED

    def test_existing_and_still_stopped(self):
        ver, t = _sdk_verifier({
            "/thdfv-vm-stopped/instanceView": (200, {"statuses": [{"code": "PowerState/stopped"}]}),
            "/thdfv-vm-stopped": (200, {"id": VM_ID, "name": "thdfv-vm-stopped", "type": "Microsoft.Compute/virtualMachines"}),
        })
        assert ver.verify(VM_ID, STOPPED_TYPE, PROBLEM).status == av.VERIFIED
        assert [p.rsplit("/", 1)[-1] for _, p in t.requests] == ["thdfv-vm-stopped", "instanceView"]
        assert {m for m, _ in t.requests} == {"GET"}

    def test_existing_but_deallocated(self):
        ver, _ = _sdk_verifier({
            "/thdfv-vm-stopped/instanceView": (200, {"statuses": [{"code": "PowerState/deallocated"}]}),
            "/thdfv-vm-stopped": (200, {"id": VM_ID}),
        })
        assert ver.verify(VM_ID, STOPPED_TYPE, PROBLEM).status == av.SUPPRESSED_STATE_CHANGED


# ── Provider integration: collect(), provenance, sanitizer ──────────────

def _rec(name=REC_NAME, rid=VM_ID, problem=PROBLEM, type_id=STOPPED_TYPE):
    return SimpleNamespace(
        id=f"{rid}/providers/Microsoft.Advisor/recommendations/{name}", name=name, impact="Medium",
        impacted_field="Microsoft.Compute/virtualMachines", impacted_value=rid.rsplit("/", 1)[-1],
        recommendation_type_id=type_id, last_updated=datetime(2026, 12, 23, 10, 17, 19, tzinfo=timezone.utc),
        resource_metadata=SimpleNamespace(resource_id=rid),
        short_description=SimpleNamespace(problem=problem, solution="Deallocate the VM"),
    )


def _provider_with(recs_by_cat, arm):
    p = AzureProvider(credential=MagicMock(), subscription_id=SUB)
    p.verifier = _verifier(arm)
    for name in ("_collect_cost_management", "_collect_vms", "_collect_unattached_disks", "_collect_storage_accounts",
                 "_collect_storage_secure_transfer", "_collect_storage_public_access",
                 "_collect_nsg_open_management_ports", "_collect_security_center", "_collect_empty_resource_groups"):
        setattr(p, name, MagicMock(return_value=[]))
    client = MagicMock()
    client.recommendations.list.side_effect = lambda filter: recs_by_cat.get(filter.split("'")[1], [])
    return p, client


class TestProviderAdvisor:
    def test_deleted_rec_is_suppressed_not_returned_and_recorded(self):
        p, client = _provider_with({"Cost": [_rec()]}, FakeArm(get=_http_error(404, "ResourceGroupNotFound", ResourceNotFoundError)))
        with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
            out = p.collect()
        assert out == []
        assert len(p.suppressed) == 1
        s = p.suppressed[0]
        assert s.verification == av.SUPPRESSED_DELETED and "ResourceGroupNotFound" in s.verification_reason
        assert s.source == "azure_advisor" and s.provider_ref == REC_NAME
        assert s.provider_updated_at.startswith("2026-12-23T10:17:19")
        assert s.estimated_monthly_waste_usd == 0.0  # pass-through never carries money

    def test_existing_rec_is_actionable_with_provenance(self):
        p, client = _provider_with({"Cost": [_rec()]}, FakeArm(power_state="PowerState/stopped"))
        with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
            (f,) = p.collect()
        assert f.actionable and f.verification == av.VERIFIED
        assert f.category == Category.WASTE and f.severity == Severity.MEDIUM
        assert "As reported by Azure Advisor (last updated 2026-12-23T10:17:19" in f.description
        d = f.to_dict()
        assert d["source"] == "azure_advisor" and d["provider_ref"] == REC_NAME and d["actionable"] is True
        assert p.suppressed == []

    def test_unverified_rec_is_returned_labeled_and_not_actionable(self):
        p, client = _provider_with({"Cost": [_rec()]}, FakeArm(get=_http_error(403, "AuthorizationFailed")))
        with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
            (f,) = p.collect()
        assert not f.actionable and f.verification == av.UNVERIFIED
        assert f.title.startswith("Unverified: ")
        assert "not actionable until confirmed" in f.description
        assert p.suppressed == []

    def test_mixed_batch_partitions_exactly(self):
        gone = _rec(name="a" * 64, rid=VM_ID.replace("thdfv-vm-stopped", "gone"))
        here = _rec(name="b" * 64, rid=VM_ID.replace("thdfv-vm-stopped", "here"))

        class Arm(FakeArm):
            def _get_by_id(self, rid, api_version, **kw):
                if rid.endswith("/gone"):
                    raise _http_error(404, "ResourceNotFound", ResourceNotFoundError)
                return super()._get_by_id(rid, api_version, **kw)

        p, client = _provider_with({"Cost": [gone, here]}, Arm())
        with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
            out = p.collect()
        assert [f.provider_ref for f in out] == ["b" * 64]
        assert [f.provider_ref for f in p.suppressed] == ["a" * 64]

    def test_repeat_collect_resets_suppressed(self):
        p, client = _provider_with({"Cost": [_rec()]}, FakeArm(get=_http_error(404, "ResourceNotFound", ResourceNotFoundError)))
        with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
            p.collect()
            p.collect()
        assert len(p.suppressed) == 1


class TestProviderDefender:
    def _assessment(self, rid):
        return SimpleNamespace(
            id=f"{rid}/providers/Microsoft.Security/assessments/1195afff-c881-495e-9bc5-1486211ae03f",
            name="1195afff-c881-495e-9bc5-1486211ae03f",
            resource_details=SimpleNamespace(source="Azure", id=rid),
            status=SimpleNamespace(code="Unhealthy", status_change_date=datetime(2026, 12, 20, tzinfo=timezone.utc),
                                   first_evaluation_date=None),
            metadata=SimpleNamespace(severity="High", display_name="Disk encryption", description="d", remediation_description="r"),
        )

    def test_defender_assessment_on_deleted_resource_is_suppressed(self):
        p = AzureProvider(credential=MagicMock(), subscription_id=SUB)
        p.verifier = _verifier(FakeArm(get=_http_error(404, "ResourceNotFound", ResourceNotFoundError)))
        client = MagicMock()
        client.assessments.list.return_value = [self._assessment(VM_ID)]
        with patch("audit.providers.azure.SecurityCenter", return_value=client):
            (f,) = p._collect_security_center()
        assert f.suppressed and f.source == "azure_defender"
        assert f.provider_updated_at.startswith("2026-12-20")

    def test_defender_assessment_on_existing_resource_is_verified(self):
        p = AzureProvider(credential=MagicMock(), subscription_id=SUB)
        p.verifier = _verifier(FakeArm())
        client = MagicMock()
        client.assessments.list.return_value = [self._assessment(VM_ID)]
        with patch("audit.providers.azure.SecurityCenter", return_value=client):
            (f,) = p._collect_security_center()
        assert f.actionable and "Microsoft Defender for Cloud" in f.description


def test_unexpected_verifier_error_is_unverified_not_crash():
    p, client = _provider_with({"Cost": [_rec()]}, FakeArm())
    p.verifier = MagicMock()
    p.verifier.verify.side_effect = KeyError("boom")
    with patch("audit.providers.azure.AdvisorManagementClient", return_value=client):
        (f,) = p.collect()
    assert f.verification == av.UNVERIFIED


def test_sanitizer_keeps_provenance_and_scrubs_reason():
    f = Finding(provider="azure", category=Category.WASTE, severity=Severity.MEDIUM, service="ADVISOR",
                resource_type="Microsoft.Compute/virtualMachines", resource_id="vm1", title="t", description="d",
                remediation="r", source="azure_advisor", provider_ref=REC_NAME,
                provider_updated_at="2026-12-23T10:17:19+00:00", verification="unverified",
                verification_reason=f"lookup of /subscriptions/{SUB} failed")
    s = sanitize_finding(f)
    assert (s.source, s.provider_ref, s.provider_updated_at, s.verification) == (
        "azure_advisor", REC_NAME, "2026-12-23T10:17:19+00:00", "unverified")
    assert SUB not in s.verification_reason


def test_native_findings_default_to_live_inventory_and_actionable():
    f = Finding(provider="azure", category=Category.WASTE, severity=Severity.LOW, service="DISK",
                resource_type="managed_disk", resource_id="d", title="t", description="d", remediation="r")
    assert f.source == "native" and f.verification == "live_inventory" and f.actionable
    assert f.to_dict()["actionable"] is True
