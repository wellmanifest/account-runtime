#!/usr/bin/env python3
"""Resource-access v1 conformance checks for Wellmanifest account-runtime."""

from __future__ import annotations

import copy
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from standard import account_primitives as _pr
except ImportError:
    import account_primitives as _pr  # type: ignore[no-redef]

ContractError = _pr.ContractError
exact = _pr.exact
bounded_list = _pr.bounded_list
unique_list = _pr.unique_list
str_choice = _pr.str_choice

ROOT = Path(__file__).resolve().parent
RESOURCE_ACCESS_SCHEMA_PATH = ROOT / "resource-access.schema.json"
RESOURCE_ACCESS_EXAMPLE_PATH = ROOT / "resource-access.example.json"
RESOURCE_ACCESS_SCHEMA_URI = "https://wellmanifest.dev/schemas/resource-access/v1"
RESOURCE_ACCESS_SCHEMA_ID = "wellmanifest.resource-access-catalog/v1"
RESOURCE_ACCESS_SCHEMA_DIGEST = "8954e32daf3e038e8a466a9f87264ebcf6c3828d7f2f51ce621028da77343438"
RESOURCE_ACCESS_EXAMPLE_DIGEST = "1466616b8720bf91c11719895650d1f006563b5f99c5e15996057698aa215b0a"
SERVICE_ACCESS_DETAIL_REF = "schema://wellmanifest.dev/service-access/v1"

KINDS = frozenset(
    {
        "service", "software", "device", "data-source",
        "operation", "connector", "credential-ref", "grant-ref",
    }
)
REFERENCE_KINDS = frozenset({"credential-ref", "grant-ref"})
REFERENCE_SCHEMES = {"credential-ref": "vault", "grant-ref": "grant"}
EFFECTS = frozenset({"observe", "read", "write", "provision", "actuate", "destroy"})
MUTATING_EFFECTS = frozenset({"write", "provision", "actuate", "destroy"})
PROVENANCE_MODES = frozenset({"declared", "discovered", "generated"})
GRANT_MODES = frozenset({"none", "exact-plan-single-use-grant"})
RESOURCE_KEYS = {
    "id", "kind", "class", "address", "ownerRef", "provenance", "effects",
    "requires", "control", "detailRefs", "invocable",
}
GAP_KEYS = {"kind", "class", "effect", "reasonCode", "requiredOwnerRef", "requiredCapability"}
EXPECTED_BOUNDARY = {
    "acts": False,
    "authority": "evidence-only",
    "knowledgeGrantsAuthority": False,
    "credentialValuesAllowed": False,
    "discoveryGrantsInvocation": False,
    "gapFallback": "knowledge-gap",
    "supervisorDecisionScope": "declared-resources-only",
    "supervisorMayAddResources": False,
    "supervisorMayGrantAuthority": False,
}


class ResourceAccessContracts:
    def __init__(self) -> None:
        self.schema = _pr.load_strict_json(RESOURCE_ACCESS_SCHEMA_PATH)
        self.example = _pr.load_strict_json(RESOURCE_ACCESS_EXAMPLE_PATH)
        defs = self.schema.get("$defs", {})
        names = (
            "identifier", "sha256Ref", "locator", "schemaRef", "operationRef",
            "registryRef", "repositoryRef",
        )
        self.patterns = {
            name: _pr.compile_anchored_pattern(defs[name]["pattern"]) for name in names
        }
        self.max_lengths: dict[str, int | None] = {
            name: defs[name].get("maxLength") for name in names
        }

    def ref(self, name: str, value: Any) -> str:
        max_len = self.max_lengths[name]
        if (
            not isinstance(value, str)
            or (max_len is not None and len(value) > max_len)
            or self.patterns[name].fullmatch(value) is None
        ):
            raise ContractError(f"RESACCESS-REF-001: invalid {name}")
        return _pr.validate_safe_uri_segments(value, f"RESACCESS-REF-001: invalid {name}")

    def locator(self, value: Any) -> str:
        if not isinstance(value, str):
            raise ContractError("RESACCESS-REF-001: invalid locator")
        if "?" in value or "#" in value:
            raise ContractError("RESACCESS-SECRET-001: locator carries a query or fragment")
        if "://" in value:
            authority = value.partition("://")[2].partition("/")[0]
            if "@" in authority and ":" in authority.rpartition("@")[0]:
                raise ContractError("RESACCESS-SECRET-001: locator carries user credentials")
        return self.ref("locator", value)

    def integrity(self) -> None:
        if self.schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            raise ContractError("RESACCESS-DOC-001: unexpected schema dialect")
        if self.schema.get("$id") != RESOURCE_ACCESS_SCHEMA_URI:
            raise ContractError("RESACCESS-DOC-001: unexpected schema identifier")
        if _pr.digest(_pr.canonical(self.schema)) != RESOURCE_ACCESS_SCHEMA_DIGEST:
            raise ContractError("RESACCESS-DOC-001: schema digest mismatch")
        if _pr.digest(_pr.canonical(self.example)) != RESOURCE_ACCESS_EXAMPLE_DIGEST:
            raise ContractError("RESACCESS-DOC-001: example digest mismatch")
        _pr.assert_closed_schema(self.schema, "RESACCESS-DOC-001: object schema is not closed")


def _datetime(value: Any) -> datetime:
    try:
        return _pr.bounded_datetime(value)
    except ContractError as error:
        raise ContractError("RESACCESS-DOC-001: invalid date-time") from error


def _validate_resource(
    c: ResourceAccessContracts, item: Any, catalog_observed: datetime
) -> dict[str, Any]:
    item = exact(item, RESOURCE_KEYS)
    c.ref("identifier", item["id"])
    kind = str_choice(item["kind"], KINDS, "RESACCESS-DOC-001: unsupported resource kind")
    c.ref("identifier", item["class"])
    address = c.locator(item["address"])
    c.ref("repositoryRef", item["ownerRef"])

    provenance = exact(
        item["provenance"], {"mode", "sourceRef", "revision", "observedAt", "expiresAt"}
    )
    mode = str_choice(
        provenance["mode"], PROVENANCE_MODES, "RESACCESS-DOC-001: unsupported provenance mode"
    )
    c.ref("registryRef", provenance["sourceRef"])
    c.ref("sha256Ref", provenance["revision"])
    observed = _datetime(provenance["observedAt"])
    if observed > catalog_observed:
        raise ContractError("RESACCESS-PROVENANCE-001: resource observed after its catalog")
    expires = None if provenance["expiresAt"] is None else _datetime(provenance["expiresAt"])
    if expires is not None and expires <= observed:
        raise ContractError("RESACCESS-PROVENANCE-001: expiry precedes observation")

    effects = set(unique_list(item["effects"], "RESACCESS-DOC-001", maximum=6))
    for effect in effects:
        str_choice(effect, EFFECTS, "RESACCESS-DOC-001: unsupported effect")
    for ref in unique_list(item["requires"], "RESACCESS-DOC-001", maximum=32):
        c.ref("identifier", ref)
    control = exact(item["control"], {"grantMode", "readbackOperationRefs"})
    grant_mode = str_choice(
        control["grantMode"], GRANT_MODES, "RESACCESS-MUTATION-001: unsupported grant mode"
    )
    readback = unique_list(control["readbackOperationRefs"], "RESACCESS-REF-001", maximum=32)
    for ref in readback:
        c.ref("operationRef", ref)
    detail = unique_list(item["detailRefs"], "RESACCESS-REF-001", maximum=8)
    for ref in detail:
        c.ref("schemaRef", ref)
    invocable = item["invocable"]
    if not isinstance(invocable, bool):
        raise ContractError("RESACCESS-DOC-001: invocable must be a boolean")

    if kind in REFERENCE_KINDS:
        if address.partition(":")[0] != REFERENCE_SCHEMES[kind]:
            raise ContractError("RESACCESS-SECRET-001: reference kind uses a value channel")
        if effects or invocable:
            raise ContractError("RESACCESS-AUTHORITY-001: a reference cannot be invoked")
    if effects & MUTATING_EFFECTS and (
        grant_mode != "exact-plan-single-use-grant" or not readback
    ):
        raise ContractError("RESACCESS-MUTATION-001: effect lacks exact-plan grant or readback")
    if mode == "discovered" and (invocable or expires is None):
        raise ContractError("RESACCESS-PROVENANCE-001: discovery is an expiring observation")
    if invocable and not effects:
        raise ContractError("RESACCESS-DOC-001: invocable resource declares no effect")
    if invocable and expires is not None and expires <= catalog_observed:
        raise ContractError("RESACCESS-PROVENANCE-001: invocable resource has expired")
    return item


def _validate_graph(resources: dict[str, dict[str, Any]]) -> None:
    for rid, item in resources.items():
        for target in item["requires"]:
            if target == rid or target not in resources:
                raise ContractError("RESACCESS-DOC-001: requires an undeclared resource")
            dependency = resources[target]
            if item["invocable"] and dependency["provenance"]["mode"] == "discovered":
                raise ContractError(
                    "RESACCESS-PROVENANCE-001: invocable resource depends on an observation"
                )
        needs_credential = any(
            resources[t]["kind"] == "credential-ref" for t in item["requires"]
        )
        if (
            item["kind"] == "service"
            and needs_credential
            and SERVICE_ACCESS_DETAIL_REF not in item["detailRefs"]
        ):
            raise ContractError(
                "RESACCESS-ACCOUNT-001: credentialed service lacks a service-access profile"
            )
    state: dict[str, int] = {}
    for root in resources:
        if state.get(root):
            continue
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            node, index = stack.pop()
            if index == 0:
                state[node] = 1
            edges = resources[node]["requires"]
            if index < len(edges):
                stack.append((node, index + 1))
                child = edges[index]
                if state.get(child) == 1:
                    raise ContractError("RESACCESS-DOC-001: resource dependency cycle")
                if not state.get(child):
                    stack.append((child, 0))
            else:
                state[node] = 2


def validate_resource_access(c: ResourceAccessContracts, value: Any) -> None:
    _pr.reject_secret_material(value, "RESACCESS-SECRET-001: credential material is forbidden")
    keys = {
        "$schema", "schema", "catalogId", "sourceRevision", "observedAt",
        "resources", "gaps", "boundary",
    }
    value = exact(value, keys)
    if (
        value["$schema"] != RESOURCE_ACCESS_SCHEMA_URI
        or value["schema"] != RESOURCE_ACCESS_SCHEMA_ID
    ):
        raise ContractError("RESACCESS-DOC-001: unsupported catalog schema")
    c.ref("identifier", value["catalogId"])
    c.ref("sha256Ref", value["sourceRevision"])
    catalog_observed = _datetime(value["observedAt"])
    boundary = exact(value["boundary"], set(EXPECTED_BOUNDARY))
    if boundary != EXPECTED_BOUNDARY:
        raise ContractError("RESACCESS-AUTHORITY-001: catalog boundary is unsafe")

    resources: dict[str, dict[str, Any]] = {}
    addresses: set[tuple[str, str]] = set()
    for raw in bounded_list(value["resources"], "RESACCESS-DOC-001", minimum=1, maximum=1024):
        item = _validate_resource(c, raw, catalog_observed)
        if item["id"] in resources or (item["kind"], item["address"]) in addresses:
            raise ContractError("RESACCESS-DOC-001: duplicate resource")
        resources[item["id"]] = item
        addresses.add((item["kind"], item["address"]))
    _validate_graph(resources)

    offered = {
        (item["kind"], item["class"], effect)
        for item in resources.values()
        if item["invocable"]
        for effect in item["effects"]
    }
    gap_keys: set[tuple[str, str, str]] = set()
    for gap in bounded_list(value["gaps"], "RESACCESS-GAP-001", maximum=256):
        gap = exact(gap, GAP_KEYS)
        kind = str_choice(gap["kind"], KINDS, "RESACCESS-GAP-001: unsupported gap kind")
        c.ref("identifier", gap["class"])
        effect = str_choice(gap["effect"], EFFECTS, "RESACCESS-GAP-001: unsupported gap effect")
        c.ref("identifier", gap["reasonCode"])
        c.ref("repositoryRef", gap["requiredOwnerRef"])
        c.ref("identifier", gap["requiredCapability"])
        key = (kind, gap["class"], effect)
        if key in gap_keys or key in offered:
            raise ContractError("RESACCESS-GAP-001: gap contradicts declared resource coverage")
        gap_keys.add(key)


def _base_resource(d: dict[str, Any], rid: str) -> dict[str, Any]:
    return next(item for item in d["resources"] if item["id"] == rid)


def run_resource_access_conformance() -> dict[str, Any]:
    contracts = ResourceAccessContracts()
    contracts.integrity()
    validate_resource_access(contracts, contracts.example)
    rejected: list[str] = []

    def reject_case(name: str, code: str, mutate: Callable[[dict[str, Any]], Any]) -> None:
        candidate = copy.deepcopy(contracts.example)
        mutate(candidate)
        try:
            validate_resource_access(contracts, candidate)
        except ContractError as error:
            if not str(error).startswith(code + ":"):
                raise AssertionError(f"{name} rejected as {error}, expected {code}") from error
            rejected.append(name)
        else:
            raise AssertionError(f"resource-access adversarial case accepted: {name}")

    r = _base_resource
    cases: tuple[tuple[str, str, Callable[[dict[str, Any]], Any]], ...] = (
        ("catalog-acts", "RESACCESS-AUTHORITY-001", lambda d: d["boundary"].update(acts=True)),
        (
            "discovery-grants-invocation",
            "RESACCESS-AUTHORITY-001",
            lambda d: d["boundary"].update(discoveryGrantsInvocation=True),
        ),
        (
            "discovered-invocable",
            "RESACCESS-PROVENANCE-001",
            lambda d: r(d, "lan-printer").update(invocable=True),
        ),
        (
            "discovered-without-expiry",
            "RESACCESS-PROVENANCE-001",
            lambda d: r(d, "lan-printer")["provenance"].update(expiresAt=None),
        ),
        (
            "invocable-depends-on-observation",
            "RESACCESS-PROVENANCE-001",
            lambda d: r(d, "relay-state-query").update(requires=["lan-printer"]),
        ),
        (
            "expired-invocable",
            "RESACCESS-PROVENANCE-001",
            lambda d: d.update(observedAt="2026-12-01T11:00:00Z"),
        ),
        (
            "actuate-without-grant",
            "RESACCESS-MUTATION-001",
            lambda d: r(d, "lab-relay")["control"].update(grantMode="none"),
        ),
        (
            "actuate-without-readback",
            "RESACCESS-MUTATION-001",
            lambda d: r(d, "lab-relay")["control"].update(readbackOperationRefs=[]),
        ),
        (
            "credential-value-channel",
            "RESACCESS-SECRET-001",
            lambda d: r(d, "hosting-api-key").update(address="env://HOSTING_API_KEY"),
        ),
        (
            "password-in-locator",
            "RESACCESS-SECRET-001",
            lambda d: r(d, "hosting-api").update(address="https://admin:hunter2@api.example.test"),
        ),
        (
            "token-in-query",
            "RESACCESS-SECRET-001",
            lambda d: r(d, "hosting-api").update(address="https://api.example.test/v2?key=abcd"),
        ),
        (
            "secret-material",
            "RESACCESS-SECRET-001",
            lambda d: d.update(secretMaterial="s" + "k-" + ("a" * 30)),
        ),
        (
            "invocable-credential",
            "RESACCESS-AUTHORITY-001",
            lambda d: r(d, "hosting-api-key").update(invocable=True, effects=["read"]),
        ),
        (
            "credentialed-service-without-profile",
            "RESACCESS-ACCOUNT-001",
            lambda d: r(d, "hosting-api").update(detailRefs=[]),
        ),
        (
            "undeclared-dependency",
            "RESACCESS-DOC-001",
            lambda d: r(d, "hosting-api").update(requires=["missing-resource"]),
        ),
        (
            "dependency-cycle",
            "RESACCESS-DOC-001",
            lambda d: r(d, "lab-relay").update(requires=["relay-state-query"]),
        ),
        (
            "duplicate-resource",
            "RESACCESS-DOC-001",
            lambda d: d["resources"].append(copy.deepcopy(d["resources"][0])),
        ),
        (
            "mutable-readback-ref",
            "RESACCESS-REF-001",
            lambda d: r(d, "lab-relay")["control"].update(
                readbackOperationRefs=["operation://example.test/device/relay/state"]
            ),
        ),
        (
            "gap-contradicts-resource",
            "RESACCESS-GAP-001",
            lambda d: d["gaps"].append(
                {
                    "kind": "device",
                    "class": "gpio-relay",
                    "effect": "actuate",
                    "reasonCode": "operation-not-reviewed",
                    "requiredOwnerRef": "repository://example.test/device-registry",
                    "requiredCapability": "relay.actuate",
                }
            ),
        ),
    )
    for name, code, mutate in cases:
        reject_case(name, code, mutate)

    kinds = sorted({item["kind"] for item in contracts.example["resources"]})
    return {
        "schema": "wellmanifest.resource-access-conformance/v1",
        "schemaDigest": "sha256:" + RESOURCE_ACCESS_SCHEMA_DIGEST,
        "exampleDigest": "sha256:" + RESOURCE_ACCESS_EXAMPLE_DIGEST,
        "resourcesAccepted": len(contracts.example["resources"]),
        "kindsCovered": kinds,
        "gapsAccepted": len(contracts.example["gaps"]),
        "adversarialRejected": rejected,
    }
