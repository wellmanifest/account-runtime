# Ticket 015: Migrate serviceRef to canonical scoped service URIs

- **ID**: ticket-015
- **Status**: IN_PROGRESS

## Goal and scope

Align the account-runtime serviceRef grammar with wellmanifest/scope 0.2.0 so a
service reference carries domain/org/project[/workspace[/user]]/service.

## Acceptance criteria

- [x] AC-01: Schema and fixtures accept 4-6 segment service references.
- [x] AC-02: Conformance suite and tests pass.
