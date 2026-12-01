# Resource access catalog

```dsl
DOCUMENT RESOURCE_ACCESS
VERSION 1
LANGUAGE EN
MODE STRICT
SCHEMA "wellmanifest.resource-access-catalog/v1"
HOME "wellmanifest/account-runtime"
SHAPE "domain_pack"
COMPOSES "wellmanifest/authority-lifecycle"
COMPOSES "wellmanifest/secrets"
COMPOSES "wellmanifest/poa"
REFERENCES "wellmanifest.service-access-catalog/v1"
```

## Purpose and ownership

`wellmanifest.resource-access-catalog/v1` is one typed registry of what an
adopter can reach and operate, and how:

> Which services, software, devices, data sources, operations and connectors
> exist; which credential and grant references they require; what effect each
> one has; where each entry came from; and until when the entry is valid?

It is a new document family in `wellmanifest/account-runtime`. It extends the
pack beyond accounts because account-runtime already owns the boundary between
observed evidence and scoped execution, and `service-access-catalog/v1` already
links a service, a credential kind, a connector and an operation. This family
generalizes that edge to devices, data, software and operations without
altering the immutable `account-runtime/v1` and `service-access-catalog/v1`
families.

| Concern | HOME | Resource-access relation |
| --- | --- | --- |
| Account-derived service observe/provision profiles | this pack, `service-access-catalog/v1` | a credentialed `service` MUST reference it |
| Credential values, vault entries | `wellmanifest/secrets` | only `vault://` references (`credential-ref`) |
| Grants, leases, revocation | `wellmanifest/authority-lifecycle` | only `grant://` references (`grant-ref`); never mints |
| Capability → single binding resolution | `wellmanifest/poa` | discovered entries are observations, not bindings |
| Operation detail (input/output, deployment revision) | `wellmanifest/mcp`, `wellmanifest/dockuri` | `detailRefs` points at their schema |
| Data-source detail | `wellmanifest/data-plane`, `wellmanifest/logs` | `detailRefs` points at their schema |
| Device configuration | `wellm` IoT device config, `wellmanifest/oql` | `detailRefs` points at their schema |
| Registry storage, scanning, transport | adopter runtime | never HOME in Wellmanifest |

## Entry model

Each `resources[]` entry is closed and has the same shape for every kind:

| Field | Meaning |
| --- | --- |
| `id` | catalog-local identifier, unique |
| `kind` | `service`, `software`, `device`, `data-source`, `operation`, `connector`, `credential-ref`, `grant-ref` |
| `class` | adopter refinement within the kind, e.g. `https-api`, `gpio-relay`, `log-stream`, `plan`, `uri-process` |
| `address` | locator (`https://`, `proc://`, `urn:`, `ipp://`, `vault://`, `grant://` ...); no query, fragment or password |
| `ownerRef` | repository that owns the resource description |
| `provenance` | `mode` (`declared`, `discovered`, `generated`), `sourceRef` registry, content `revision`, `observedAt`, `expiresAt` |
| `effects` | shared vocabulary: `observe`, `read`, `write`, `provision`, `actuate`, `destroy` |
| `requires` | ids of resources this one needs (credential, grant, service, device, connector) |
| `control` | `grantMode` and independent `readbackOperationRefs` |
| `detailRefs` | versioned `schema://` refs to the owning domain schema; never inlined |
| `invocable` | whether a consumer may select it for invocation after its own policy and grant checks |

Effect crosswalk for adopters:

| resource-access | `mcp/registry/v1` | `operations/v1` | `api-registry/v1` |
| --- | --- | --- | --- |
| `observe`, `read` | pure / read effect | query | `read_only=true` |
| `write`, `provision`, `destroy` | mutating effect | command | `read_only=false` |
| `actuate` (physical device) | mutating effect | command | `read_only=false` |

## Normative invariants

1. The catalog has `acts=false` and `authority=evidence-only`. No catalog,
   Supervisor or model may add a resource, mint a grant or treat knowledge as
   authority.
2. `credential-ref` entries MUST use `vault://` and `grant-ref` entries MUST
   use `grant://`. Both have no effects and are never invocable. Values,
   `env://` value channels, passwords in locators and query strings are
   forbidden anywhere in the document.
3. Every `write`, `provision`, `actuate` or `destroy` effect MUST use
   `exact-plan-single-use-grant` and at least one immutable readback operation
   (`operation://.../vN`). An apply response is not readback.
4. `provenance.mode=discovered` is an expiring observation: it MUST carry
   `expiresAt` and MUST NOT be invocable. An invocable entry MUST NOT require a
   discovered entry. Scans, mDNS, port probes and observed log URIs therefore
   never create invocation rights.
5. `expiresAt` MUST follow `observedAt`; no entry is observed after its
   catalog; an invocable entry MUST NOT be expired at the catalog time.
6. An invocable entry declares at least one effect. `requires` MUST name
   declared resources, never itself, and the dependency graph is acyclic.
7. A `service` that requires a `credential-ref` MUST reference
   `schema://wellmanifest.dev/service-access/v1`: credentialed access to an
   account-derived service is governed by a reviewed service-access profile.
8. A requested `(kind, class, effect)` that no invocable entry offers is a
   `knowledge-gap` with owner and required capability. A gap for an offered
   tuple is contradictory and non-conforming. A runtime MUST NOT substitute a
   similar resource or construct a locator from prose.

## Adopter crosswalk (informative)

The standard proves the shape and boundaries; it never scans, stores or calls.

| Adopter | Role | Mapping |
| --- | --- | --- |
| `uritime/urtlog` `UnifiedRegistry` | reference store and search | `uri` → `operation`, `url` → `service`, `urn` → `data-source` / `device` / `credential-ref`; observed log URIs → `discovered`; imports → `generated` |
| TellMesh | access gateway publisher | services, devices, `credential-ref`, `grant-ref`; replaces `env://` value resolution with vault references |
| OQLLM / `oqllm/proxy` | operator consumer | consumes invocable `operation` entries instead of hard-coded lists; `oqllm.poa.catalog/v1` maps to `operation` + `generated` |

## Diagnostics

| Code | Meaning |
| --- | --- |
| `RESACCESS-DOC-001` | shape, uniqueness, effect, dependency or kind rule is invalid |
| `RESACCESS-REF-001` | a locator, owner, registry, schema or operation reference is malformed or mutable |
| `RESACCESS-SECRET-001` | credential material, a value channel, a password or a query string was present |
| `RESACCESS-PROVENANCE-001` | discovery used as authority, missing/invalid expiry or expired invocable entry |
| `RESACCESS-MUTATION-001` | a mutating effect lacks exact-plan grant control or independent readback |
| `RESACCESS-ACCOUNT-001` | a credentialed service lacks its service-access profile reference |
| `RESACCESS-GAP-001` | a gap is malformed, duplicated or contradicts an offered resource |
| `RESACCESS-AUTHORITY-001` | the catalog or a reference entry was allowed to act or be invoked |

`python3 standard/conformance.py --all` validates the neutral example (all
eight kinds) and proves these fail-closed boundaries through adversarial
mutations. `python3 standard/conformance.py --file <catalog>` validates an
adopter document. The example is illustrative; concrete catalogs are versioned
by each adopter.
