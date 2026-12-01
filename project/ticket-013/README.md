# Ticket 013: Extend account-runtime with resource-access catalog for services software devices data and credential refs

- **ID**: ticket-013
- **Owner**: tom
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Owner decision (2026-12-01, after urtlog ticket-116 analysis): extend
`wellmanifest/account-runtime` rather than creating a new registry pack. Add
the closed document family `wellmanifest.resource-access-catalog/v1`
(`standard/resource-access.schema.json`, example, conformance module and tests)
plus `docs/RESOURCE_ACCESS.md`. It is one typed registry for services,
software, devices, data sources, operations, connectors and credential/grant
references, with provenance (`declared`/`discovered`/`generated`), expiry,
a shared effect vocabulary, exact-plan grant plus readback for mutating
effects, and a mandatory service-access reference for credentialed services.
Existing `account-runtime/v1` and `service-access-catalog/v1` stay unchanged.
Adopter changes (urtlog, TellMesh, OQLLM) are follow-up tickets.

## Acceptance criteria

- [x] AC-01: `python3 standard/conformance.py --all` accepts the neutral
      example covering all eight kinds and rejects every adversarial mutation
      with its stable `RESACCESS-*` code; `pytest -q` passes.
- [x] AC-02: `ruff check --no-cache standard tests` passes and every
      `standard/*.py` module stays under 500 lines.
- [ ] AC-03: `./project/governance-check.sh --base origin/main` and
      `wellman check` pass; independent Validator review of the exact head.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
