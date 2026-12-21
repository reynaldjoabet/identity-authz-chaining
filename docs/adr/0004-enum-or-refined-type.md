# 4. Enum for closed lists, refined type for open ones

Status: accepted, 2026-12-22

## Context

Value sets such as grant types, token type identifiers and error codes were sometimes enums and sometimes strings, with no rule for which.

## Decision

The test is whether the list is closed, not whether it is finite.

- **Enum** when the list changes only when our code does, and a value outside it is an error: `GrantType`, `ClientAuthMethod`, `ExpectedJwtType`.
- **Refined type with named constants** when a registry, a configuration or the other party can bring values our code never names, which should work if well formed: `TokenTypeId` (`TokenTypeId.Jwt`), `Scope`, `OAuthErrorCode`.

Refined types use iron's `RefinedSubtype`; literals are built with `apply`, checked while compiling, and run-time values go through `either`.

## Consequences

- Adding a grant type forces a code change, as it should.
- A new token type from another party works without a release.
