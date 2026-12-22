# 7. The token exchange target is an `Ior[ResourceUri, Audience]`

Status: superseded by [16](0016-rules-shared-by-cats-and-zio.md), 2026-12-22

## Context

RFC 8693 lets a token exchange request name its target by `resource`, by `audience`, or both. Two `Option`s allowed a request with neither, which every caller had to reject again.

## Decision

`TokenExchangeRequest.target` is a cats `Ior[ResourceUri, Audience]`. `TokenExchangeRequest.from` answers `invalid_target` when the form has neither, and `TokenExchangeService.resolveTarget` matches the three cases.

## Consequences

- A request with no target cannot be built.
- Callers and the chaining client pass an `Ior` too.
