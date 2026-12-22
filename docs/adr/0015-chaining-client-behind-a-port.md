# 15. The chaining client reaches HTTP through a port

Status: accepted, 2026-12-22

## Context

`chaining-client` depended on `http`, and its services called an http4s `Client` directly. That broke ADR 3 (services depend on traits, not adapters), and it was the one business module where the compiler could not enforce it. Its rules could only be tested through a fake HTTP server, so its only tests were the end-to-end ones in `it`.

## Decision

- `core.service.OutgoingHttpService` is the port: `getJson` and `postForm`, with the size limit and timeout part of every call (ADR 5). It is in `core` because two modules need it: the client calls it and `http` implements it.
- `http.client.Http4sOutgoingHttpService` is the adapter.
- `chaining-client` depends only on `core`. Its services take the port, and have no `ember` constructors: the caller picks the adapter.
- `HttpKeyResolutionService` keeps calling http4s directly: it is itself an adapter.

## Consequences

- No business module can reach an I/O library; the compiler enforces it for all of them.
- The client's rules are tested in its own module with scripted answers, the adapter in `http`, and the whole flow in `it`.
- An application that chains adds `http` (or its own adapter) itself, and writes one more line to build the client.
- Supersedes the `chaining-client` row of ADR 12.
