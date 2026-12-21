# 13. One authorization server app; the registrations choose its grants

Status: accepted, 2026-12-22

## Context

There were two apps, one per RFC role: domain A's AS (token exchange) and domain B's AS (JWT grant). "A" and "B" are the RFC's names for the two sides of one exchange, not kinds of server. In a real deployment a domain's AS usually plays both roles: A for its users going out, B for other domains' users coming in. The two apps duplicated `Main`, the config and most of the wiring, and the token endpoint already dispatches by `grant_type`.

## Decision

One app, `authorization-server`. Its registrations file turns the grants on:

- `target_domains` listed: it serves the token exchange (RFC 10092 section 2.3).
- `trusted_domains` listed: it serves the JWT grant (section 2.4).
- Both: both, from one token endpoint, and the metadata lists both grant types.
- Neither: it refuses to start.

There is no separate switch: a grant with no domains could never succeed, and a switch could disagree with the lists. Docker Compose runs the one image twice, as domain A and as domain B.

## Consequences

- One image, one set of settings to document, one wiring to test.
- A domain adds the other role by adding domains to its file, without deploying anything new.
- One signing key signs both the grants and the access tokens of a server.
- Supersedes the two apps of ADR 2.
