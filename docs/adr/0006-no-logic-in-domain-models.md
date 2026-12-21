# 6. Domain models hold data and invariants, not rules

Status: accepted, 2026-12-22

## Context

Some models signed JWTs (`SigningKey.sign`), built metadata from services (`AuthorizationServerMetadata.of`) or fetched documents (`WellKnown`). Models then depended on services, and the rules were spread out.

## Decision

- **Invariants** (what makes a value valid at all) are in the types: refined types, smart constructors such as `SigningKey.from`, enums.
- **Business rules** (what is allowed in a situation) are in services: `JwtService.sign`, `JwtService.checkTimes`, `MetadataService`, `WellKnownService`.
- **Uniqueness** across entries is the repository's: `InMemoryClientRepository.apply` refuses two clients with one id, a database adapter uses constraints.

A model may have small derived values of its own data (`TargetDomain.audienceValue`).

## Consequences

- Models never import services.
- A rule has one home, so changing it is one edit.
