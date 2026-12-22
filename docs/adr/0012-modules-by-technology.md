# 12. Pure modules in the middle, one adapter module per technology

Status: accepted, 2026-12-22; `service/ports` superseded by [14](0014-ports-next-to-services.md), the `chaining-client` row by [15](0015-chaining-client-behind-a-port.md), the module table by [16](0016-rules-shared-by-cats-and-zio.md) (each role now has its rules, a cats and a ZIO module)

## Context

ADR 2 split the code by role and put the shared code in one `platform` module. `platform` then held two kinds of code: pure code every role needs (JWT checks, the key and replay ports, metadata) and I/O (outgoing HTTP, the routes, the HTTP server, configuration). Its name needed a list to explain it. And because `chaining-client` depended on it, a workload that only chains pulled in the HTTP server and ciris. The feature modules imported nothing from http4s, fs2 or ciris: only the pure parts.

## Decision

Modules are named for what they hold: the business code by role, the adapters by technology.

| Module | Holds | Libraries |
|---|---|---|
| `core` | shared domain (`core.domain`), pure services (`JwtService`, `MetadataService`, `WellKnownService`), the ports (`KeyResolutionService`, `ReplayProtectionService`, `GrantTypeService`), the in-memory adapters (`core.inmemory`), JSON helpers (`core.json`) | cats-effect, iron, jsoniter, nimbus |
| `client-authentication`, `token-exchange`, `jwt-grant` | each role's domain, services, ports and in-memory repositories | none beyond `core` |
| `http` | `http.client`: outgoing calls, the Ember client, `HttpKeyResolutionService`; `http.server`: token endpoint, metadata, JWK Set and health routes | http4s client, Ember client, dsl. **No server engine** |
| `chaining-client` | the client that chains | `http` |
| `authorization-server` | the app: configuration (environment variables and the registrations file format: `RegisteredClientSettings`, `TargetDomainSettings`, `TrustedDomainSettings`, `KeySourceSettings`), wiring, the Ember server, `Main` (ADR 13) | Ember server, ciris, Logback |
| `postgres` | the database repositories | doobie and skunk (cats), Magnum and Quill (ZIO) |
| later: `redis` | the shared replay store | redis4cats |

What may enter `core`: pure code (no I/O library) that at least two other modules need. Code one module needs stays in that module, even if it looks general.

How the app is configured is the app's concern: the formats of its environment and its registrations file live in the app, and the feature modules know only the domain values the app builds from them.

Inside every module, including `core`, code keeps the folders of ADR 3: domain, service, service/ports, adapters. A future adapter module exists as a folder with a README until its first adapter is written, and is not in the build until then.

## Consequences

- Business modules cannot reach any I/O library; the compiler enforces it.
- A database or Redis driver lands in one module and the app, never in the feature modules.
- The client gets the HTTP client and a few unused route classes, but no server engine.
- `core` now means "no I/O library" rather than "no I/O": the in-memory adapters live there.
- Changing the registrations file format touches only the app.
- Supersedes ADR 2, and the part of ADR 3 that put adapters inside the feature modules.
