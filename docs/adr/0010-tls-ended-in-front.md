# 10. TLS is ended in front of the servers

Status: accepted, 2026-12-22

## Context

Issuer identifiers and endpoint URLs must be `https` (RFC 8414, RFC 9068). The servers could hold certificates themselves, or sit behind an ingress or a load balancer that does.

## Decision

The servers listen on plain HTTP (`HttpServer.ember`). TLS is ended by the platform in front of them. The public URLs (`ISSUER`, `TOKEN_ENDPOINT`, `JWKS_URI`) are configured, never taken from the request's `Host`.

## Consequences

- Certificates are managed once, by the platform.
- The servers must not be reachable except through the TLS proxy; the network policy has to say so.
- A forged `Host` header cannot change the issuer.
