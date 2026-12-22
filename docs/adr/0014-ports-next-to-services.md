# 14. Ports live in `service`, not in a folder of their own

Status: accepted, 2026-12-22

## Context

ADR 3 put the traits that services need from the outside in `service.ports`. Six traits needed four `ports` packages, three of them with a single file. The folder said nothing the names don't: `*Repository` already marks storage (ADR 5), and an adapter's name says what backs it (`InMemoryClientRepository`, `HttpKeyResolutionService`).

## Decision

The traits stay, but in `service`, next to the services that use them: `clientauth.service.ClientRepository`, `core.service.KeyResolutionService`. There is no `ports` package.

Everything else in ADR 3 and ADR 12 holds: services depend on the traits, never on an adapter; adapters stay in their own packages; only `wiring.Application` chooses them.

## Consequences

- One folder level and one import path fewer.
- The folder no longer shows which traits have adapters outside the services; the trait's documentation says so.
- Supersedes the `service.ports` part of ADR 3 and ADR 12.
