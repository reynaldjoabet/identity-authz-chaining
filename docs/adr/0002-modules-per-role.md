# 2. One sbt module per role, dependencies pointing inward

Status: superseded by [12](0012-modules-by-technology.md) and [13](0013-one-authorization-server-app.md)

## Context

RFC 10092 has three roles: domain A's authorization server, domain B's authorization server, and the client in domain A. They share the protocol vocabulary but none needs another's code. In one module nothing stopped B's code from calling A's.

## Decision

The build has these modules:

| Module | Package | Depends on |
|---|---|---|
| `core` | `identitychaining.core` | nothing (cats-effect, iron, jsoniter, nimbus) |
| `platform` | `identitychaining.platform` | core |
| `client-authentication` | `identitychaining.clientauth` | platform |
| `token-exchange` | `identitychaining.tokenexchange` | client-authentication |
| `jwt-grant` | `identitychaining.jwtgrant` | client-authentication |
| `chaining-client` | `identitychaining.client` | platform |
| `authorization-server-a`, `authorization-server-b` | `identitychaining.servera`, `.serverb` | token-exchange, jwt-grant |
| `it` | test only | everything |

Each module's tests may use the test kits of the modules it depends on (`test->test`). Every module has its own package, so `private[pkg]` means the same as "inside this module".

## Consequences

- Code that crosses roles does not compile.
- A change to one side rebuilds and retests only what depends on it.
- Moving a type between modules is a package change for its users.
