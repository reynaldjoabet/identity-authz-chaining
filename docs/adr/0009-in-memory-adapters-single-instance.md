# 9. In-memory adapters first; one instance per authorization server

Status: accepted, 2026-12-22

## Context

Production needs shared storage for registrations and for replay protection, but no deployment needs it yet, and the protocol work should not wait for it.

## Decision

- Repositories and the replay store are in memory. Each app runs as **one instance**.
- Before running more than one instance, the replay store must be shared (Redis, see `modules/redis/README.md`), or a grant could be used once on each instance.
- Registrations move to Postgres when they must change without a restart (the repositories exist, see `modules/postgres/README.md`; the app does not use them yet).

## Consequences

- Simple to run and to test.
- Horizontal scaling is blocked until the Redis adapter exists; this record is the reminder.
