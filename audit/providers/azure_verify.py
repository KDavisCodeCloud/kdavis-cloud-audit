"""Live-state verification for Azure provider pass-through recommendations.

Azure Advisor and Microsoft Defender for Cloud keep recommending changes to
resources for a day or two after those resources are deleted or changed
(seen live 2026-12-26: Advisor still said "deallocate stopped VM" for a VM
whose resource group had been deleted the day before). Passing those through
unchecked tells a customer to act on something that no longer exists.

Before a pass-through recommendation is presented as actionable, this module:

1. GETs the referenced resource by its ARM id (read-only; Reader's ``*/read``
   covers it) to confirm it still exists.
2. For recommendations whose advice depends on a resource's current state
   (VM stop/deallocate/shutdown advice), reads the VM's ``instanceView``
   power state (``Microsoft.Compute/virtualMachines/instanceView/read``,
   also inside Reader's ``*/read``) and checks it still matches.

Outcomes (``Verification.status``):

- ``verified``                 exists (and state matches where a state rule applies): actionable
- ``suppressed_deleted``       ARM said the resource or its resource group is gone (404 with
                               ResourceNotFound / ResourceGroupNotFound): not shown, recorded
- ``suppressed_state_changed`` exists, but its current state means the advice no longer applies
                               (e.g. "deallocate stopped VM" on a VM already deallocated): not shown, recorded
- ``unverified``               could not tell (403/AuthorizationFailed, throttling, 5xx, timeout,
                               unknown resource type, lookup budget spent): shown, but labeled and
                               NOT actionable. Never treated as a deletion.

Only a confirmed 404 suppresses. Every other failure mode is "unverified" so
an outage or a missing permission can never hide a real recommendation, and
can never make a stale one look actionable either.

Lookups are cached per resource id and capped per scan (``max_lookups``) so a
subscription with thousands of recommendations cannot turn verification into
an unbounded ARM fan-out; anything past the cap is ``unverified``. The SDK
clients' own retry policy (bounded, honors Retry-After) handles 429/503.
"""

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
    ServiceRequestError,
    ServiceResponseError,
)

log = logging.getLogger(__name__)

VERIFIED = "verified"
UNVERIFIED = "unverified"
SUPPRESSED_DELETED = "suppressed_deleted"
SUPPRESSED_STATE_CHANGED = "suppressed_state_changed"
LIVE_INVENTORY = "live_inventory"  # native findings: the collector read live state itself

ACTIONABLE_STATUSES = frozenset({VERIFIED, LIVE_INVENTORY})
SUPPRESSED_STATUSES = frozenset({SUPPRESSED_DELETED, SUPPRESSED_STATE_CHANGED})

# 404 error codes that mean "this resource (or its resource group) does not exist".
# Anything else with a 404 (NoRegisteredProviderFound, InvalidResourceType, ...) is NOT proof of deletion.
_DELETED_CODES = frozenset({"resourcenotfound", "resourcegroupnotfound", "notfound", "parentresourcenotfound"})

DEFAULT_MAX_LOOKUPS = 300
_READ_TIMEOUT_S = 30
_CONNECTION_TIMEOUT_S = 10
# Per-call limits: total retry window plus socket connect/read timeouts (azure-core pipeline kwargs).
_CALL_KW = {"timeout": 60, "connection_timeout": _CONNECTION_TIMEOUT_S, "read_timeout": _READ_TIMEOUT_S}

# api-versions for the resource types Advisor/Defender cost+security recommendations usually point at.
# Anything not listed is resolved from the resource provider's own metadata (providers.get, read-only).
_KNOWN_API_VERSIONS = {
    "microsoft.compute/virtualmachines": "2024-07-01",
    "microsoft.compute/disks": "2024-03-02",
    "microsoft.compute/snapshots": "2024-03-02",
    "microsoft.compute/virtualmachinescalesets": "2024-07-01",
    "microsoft.network/publicipaddresses": "2024-05-01",
    "microsoft.network/networksecuritygroups": "2024-05-01",
    "microsoft.network/networkinterfaces": "2024-05-01",
    "microsoft.network/virtualnetworks": "2024-05-01",
    "microsoft.storage/storageaccounts": "2023-05-01",
    "microsoft.keyvault/vaults": "2023-07-01",
    "microsoft.sql/servers": "2023-08-01",
    "microsoft.web/sites": "2023-12-01",
}
_RESOURCE_GROUP_API = "2022-09-01"

_SUB_ONLY_RE = re.compile(r"^/subscriptions/[^/]+/?$", re.I)
_RG_ONLY_RE = re.compile(r"^/subscriptions/[^/]+/resourcegroups/[^/]+/?$", re.I)
_PROVIDER_RE = re.compile(r"/providers/([^/]+)/([^/]+)/[^/]+", re.I)
_NESTED_SUFFIX_RE = re.compile(r"/providers/microsoft\.(advisor/recommendations|security/assessments)/[^/]+/?$", re.I)

# ── State rules ─────────────────────────────────────────────────────────
# Which VM power state a recommendation's advice assumes. Keyed first by the
# Advisor recommendationTypeId, then by problem text (Advisor's type ids for
# preview recommendations are not all documented, so text is the fallback).
_VM_STOPPED = "PowerState/stopped"
_VM_RUNNING = "PowerState/running"
_STATE_RULES_BY_TYPE_ID = {
    # "(Preview) Review and deallocate stopped virtual machines to reduce compute charges" (seen live 2026-12-26)
    "d8e33400-499d-427c-bb7e-db2c45c8461c": _VM_STOPPED,
    # "Right-size or shutdown underutilized virtual machines"
    "e10b1381-5f0a-47ff-8c7b-37bd13d7c974": _VM_RUNNING,
}
_STATE_RULES_BY_TEXT = (
    (re.compile(r"deallocate\s+stopped\s+virtual\s+machine|stopped\s+virtual\s+machines?\b", re.I), _VM_STOPPED),
    (re.compile(r"underutili[sz]ed\s+virtual\s+machine|right-?size\s+or\s+shut\s*down", re.I), _VM_RUNNING),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Verification:
    status: str
    reason: str
    checked_at: str = field(default_factory=_now_iso)

    @property
    def actionable(self) -> bool:
        return self.status in ACTIONABLE_STATUSES

    @property
    def suppressed(self) -> bool:
        return self.status in SUPPRESSED_STATUSES


def target_resource_id(provider_object_id: Optional[str], explicit: Optional[str] = None) -> Optional[str]:
    """The ARM id a recommendation/assessment is about.

    Prefers the explicit pointer (Advisor resourceMetadata.resourceId, Defender resourceDetails.id);
    otherwise strips the nested ``/providers/Microsoft.Advisor/recommendations/<n>`` (or Defender
    assessment) suffix off the object's own id."""
    if explicit and explicit.startswith("/subscriptions/"):
        return explicit.rstrip("/")
    if provider_object_id and provider_object_id.startswith("/subscriptions/"):
        stripped = _NESTED_SUFFIX_RE.sub("", provider_object_id)
        if stripped != provider_object_id:
            return stripped.rstrip("/")
    return None


def required_vm_state(recommendation_type_id: Optional[str], problem_text: Optional[str]) -> Optional[str]:
    if recommendation_type_id and recommendation_type_id.lower() in _STATE_RULES_BY_TYPE_ID:
        return _STATE_RULES_BY_TYPE_ID[recommendation_type_id.lower()]
    for pattern, state in _STATE_RULES_BY_TEXT:
        if problem_text and pattern.search(problem_text):
            return state
    return None


def resource_type_of(resource_id: str) -> Optional[str]:
    """'microsoft.compute/virtualmachines' for a VM id; None for subscription/RG ids.

    Uses the LAST /providers/<ns>/<type>/<name> segment so extension resources resolve to themselves."""
    matches = _PROVIDER_RE.findall(resource_id)
    if not matches:
        return None
    ns, typ = matches[-1]
    return f"{ns}/{typ}".lower()


def _error_code(exc: HttpResponseError) -> str:
    err = getattr(exc, "error", None)
    code = getattr(err, "code", None) if err is not None else None
    if not code:
        m = re.search(r'"code"\s*:\s*"([^"]+)"', str(getattr(exc, "message", "") or exc))
        code = m.group(1) if m else (getattr(exc, "reason", None) or "")
    return str(code or "")


def classify_lookup_error(exc: Exception) -> Verification:
    """Map an ARM lookup failure to suppressed_deleted (confirmed 404) or unverified (everything else)."""
    if isinstance(exc, (ServiceRequestError, ServiceResponseError, TimeoutError)):
        return Verification(UNVERIFIED, f"inventory lookup unavailable (timeout/network: {type(exc).__name__})")
    if isinstance(exc, ClientAuthenticationError):
        return Verification(UNVERIFIED, "inventory lookup unavailable (authentication failed)")
    if isinstance(exc, HttpResponseError):
        status = getattr(exc, "status_code", None)
        code = _error_code(exc)
        if status == 404 and code.lower() in _DELETED_CODES:
            return Verification(SUPPRESSED_DELETED, f"resource no longer exists (ARM 404 {code})")
        if status == 404 and isinstance(exc, ResourceNotFoundError) and not code:
            # A bare 404 from a typed GET with no error body: still not proof (could be a wrong api route).
            return Verification(UNVERIFIED, "inventory lookup returned 404 without an error code; not treated as deleted")
        if status == 403:
            return Verification(UNVERIFIED, f"inventory lookup unavailable (HTTP 403 {code or 'Forbidden'})")
        if status == 429:
            return Verification(UNVERIFIED, "inventory lookup unavailable (throttled, HTTP 429)")
        if status is not None and status >= 500:
            return Verification(UNVERIFIED, f"inventory lookup unavailable (HTTP {status})")
        return Verification(UNVERIFIED, f"inventory lookup failed (HTTP {status} {code})".strip())
    return Verification(UNVERIFIED, f"inventory lookup failed ({type(exc).__name__})")


def _parts(resource_id: str) -> tuple[Optional[str], Optional[str]]:
    """(resource_group, last name) of an ARM id."""
    segs = resource_id.strip("/").split("/")
    rg = None
    for i, s in enumerate(segs):
        if s.lower() == "resourcegroups" and i + 1 < len(segs):
            rg = segs[i + 1]
            break
    return rg, segs[-1] if segs else None


class ResourceVerifier:
    """Verifies pass-through recommendations against live ARM state. One per scan (holds the cache + budget).

    ``resource_client`` / ``compute_client`` are azure-mgmt-resource / azure-mgmt-compute clients (or fakes
    with the same methods): ``resources.get_by_id``, ``resource_groups.get``, ``providers.get``,
    ``virtual_machines.instance_view``. Only GETs are ever issued."""

    def __init__(self, subscription_id: str, resource_client_factory: Callable[[], object],
                 compute_client_factory: Callable[[], object], max_lookups: int = DEFAULT_MAX_LOOKUPS):
        self.subscription_id = subscription_id.lower()
        self._resource_factory = resource_client_factory
        self._compute_factory = compute_client_factory
        self._resource_client = None
        self._compute_client = None
        self.max_lookups = max_lookups
        self.lookups = 0
        self._exists_cache: dict[str, Verification] = {}
        self._state_cache: dict[str, tuple[Optional[str], Optional[Verification]]] = {}
        self._api_cache: dict[str, Optional[str]] = {}

    @property
    def resources(self):
        if self._resource_client is None:
            self._resource_client = self._resource_factory()
        return self._resource_client

    @property
    def compute(self):
        if self._compute_client is None:
            self._compute_client = self._compute_factory()
        return self._compute_client

    def _spend(self) -> bool:
        if self.lookups >= self.max_lookups:
            return False
        self.lookups += 1
        return True

    def _api_version(self, rtype: str) -> Optional[str]:
        if rtype in _KNOWN_API_VERSIONS:
            return _KNOWN_API_VERSIONS[rtype]
        if rtype in self._api_cache:
            return self._api_cache[rtype]
        ns, _, typ = rtype.partition("/")
        version = None
        try:
            provider = self.resources.providers.get(ns, **_CALL_KW)
            for rt in getattr(provider, "resource_types", None) or []:
                if str(getattr(rt, "resource_type", "")).lower() == typ:
                    stable = [v for v in (rt.api_versions or []) if "preview" not in v.lower()]
                    version = (stable or list(rt.api_versions or []) or [None])[0]
                    break
        except Exception as exc:  # noqa: BLE001 - unresolvable api-version => unverified, never deleted
            log.info("api-version lookup for %s failed: %s", rtype, exc)
        self._api_cache[rtype] = version
        return version

    def check_exists(self, resource_id: str) -> Verification:
        key = resource_id.lower()
        if key in self._exists_cache:
            return self._exists_cache[key]
        result = self._check_exists_uncached(resource_id)
        self._exists_cache[key] = result
        return result

    def _check_exists_uncached(self, resource_id: str) -> Verification:
        if _SUB_ONLY_RE.match(resource_id):
            if resource_id.strip("/").split("/")[1].lower() == self.subscription_id:
                return Verification(VERIFIED, "subscription-scoped recommendation; subscription is the scan scope")
            return Verification(UNVERIFIED, "recommendation points at a different subscription than the scan scope")
        if not self._spend():
            return Verification(UNVERIFIED, "verification lookup budget for this scan reached; not checked")
        try:
            if _RG_ONLY_RE.match(resource_id):
                rg, _ = _parts(resource_id)
                self.resources.resource_groups.get(rg, **_CALL_KW)
            else:
                rtype = resource_type_of(resource_id)
                version = self._api_version(rtype) if rtype else None
                if not version:
                    return Verification(UNVERIFIED, f"no api-version known for resource type {rtype!r}; not checked")
                self.resources.resources.get_by_id(resource_id, api_version=version, **_CALL_KW)
        except Exception as exc:  # noqa: BLE001 - classified below; only a confirmed 404 suppresses
            return classify_lookup_error(exc)
        return Verification(VERIFIED, "resource exists at scan time")

    def vm_power_state(self, resource_id: str) -> tuple[Optional[str], Optional[Verification]]:
        """(power state code, None) or (None, failure Verification)."""
        key = resource_id.lower()
        if key in self._state_cache:
            return self._state_cache[key]
        if not self._spend():
            out = (None, Verification(UNVERIFIED, "verification lookup budget for this scan reached; state not checked"))
        else:
            rg, name = _parts(resource_id)
            try:
                view = self.compute.virtual_machines.instance_view(rg, name, **_CALL_KW)
                statuses = getattr(view, "statuses", None) or []
                code = next((s.code for s in statuses if s.code and s.code.startswith("PowerState/")), None)
                out = (code, None) if code else (None, Verification(UNVERIFIED, "VM instance view has no power state"))
            except Exception as exc:  # noqa: BLE001 - classified: 404 => deleted, anything else => unverified
                out = (None, classify_lookup_error(exc))
        self._state_cache[key] = out
        return out

    def verify(self, resource_id: Optional[str], recommendation_type_id: Optional[str] = None,
               problem_text: Optional[str] = None) -> Verification:
        if not resource_id:
            return Verification(UNVERIFIED, "recommendation has no resolvable resource id; not checked")
        existence = self.check_exists(resource_id)
        if existence.status != VERIFIED:
            return existence
        required = required_vm_state(recommendation_type_id, problem_text)
        if required is None:
            return existence
        if resource_type_of(resource_id) != "microsoft.compute/virtualmachines":
            return existence
        state, failure = self.vm_power_state(resource_id)
        if failure is not None:
            return failure
        if state == required:
            return Verification(VERIFIED, f"resource exists; current power state {state} matches the recommendation")
        return Verification(SUPPRESSED_STATE_CHANGED,
                            f"resource exists but its current power state is {state}; the recommendation assumes {required}")
