# 3. Ports and adapters inside each module

Status: accepted, 2026-12-22; where adapters live superseded by [12](0012-modules-by-technology.md), `service.ports` by [14](0014-ports-next-to-services.md)

## Context

Services called repositories and HTTP clients directly, and the companion of each port built its own in-memory implementation, so the domain code decided which storage was used.

## Decision

Inside a feature module:

- `domain`: data and invariants, no I/O.
- `config`: settings case classes, and the wire forms of the registrations file.
- `service`: the business rules; `service.ports`: the traits services need from the outside (repositories).
- adapters: `persistence` (repositories), `cache` (replay stores), `client` (outgoing HTTP), `http` (routes).

A port's companion never builds an adapter. Only an app's `wiring.Application` chooses adapters. Folders for adapters that will be needed but do not exist yet (Postgres repositories, a Redis replay store) hold a README that says what goes there.

## Consequences

- Replacing an in-memory repository with a database touches one adapter and one line of wiring.
- Services are tested with in-memory adapters, adapters against the real thing in `it`.
- More files than a layered layout; each is small.
