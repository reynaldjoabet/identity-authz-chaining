# 5. Names: `*Service`, `*Repository`, verbs for HTTP helpers

Status: accepted, 2026-12-22

## Context

Names mixed roles (`RegisteredClients`, `TrustedDomainRegistry`, `Jose`, `boundedGet`), so a reader could not tell storage from logic, or what a helper did.

## Decision

- Every type with business rules ends in `Service` (`TokenExchangeService`, `JwtService`, `KeyResolutionService`).
- Every port that looks things up by key ends in `Repository` (`ClientRepository`, `TargetDomainRepository`, `TrustedDomainRepository`).
- Adapters are named by what backs them: `InMemoryClientRepository`, `HttpKeyResolutionService`, `InMemoryReplayProtectionService`.
- JWT signing and checks are `JwtService` (it handles JWTs, not JOSE in general).
- The port for calls to other servers ends in `Client`: `CommonHttpClient`, shared by discovery, key fetching and token requests. Its adapters put the library in front: `Http4sCommonHttpClient`, `ZioHttpCommonHttpClient`.
- Outgoing HTTP helpers say what they send: `getJson`, `postForm`. The size limit and timeout are part of every call, not of the name.

## Consequences

- The role of a type is in its name.
- Some names are long; that is accepted.
