# 16. The rules are written once, for a cats and a ZIO version

Status: accepted, 2026-12-22

## Context

The project ran on cats-effect and http4s only; a ZIO application had to bridge the two runtimes. The services mixed two things: decisions (is this grant acceptable, which scope is left) and effects (look up a domain, fetch keys, record a `jti`). A second version copied from the first would have two copies of the security checks, and a fix to one could miss the other.

Three ways were considered:

- **ZIO wrappers around the cats services** (`zio-interop-cats`): least code, but a ZIO user gets both libraries, `Task` errors instead of typed ones, and http4s.
- **Services abstract in `F[_]` with an own type class**: one copy, but ZIO's typed errors and layers are lost.
- **Rules as plain functions, and a thin version per library**: chosen.

## Decision

- `modules/<role>` holds the rules: domain, settings and plain functions that return `Either`. No effect library, not even cats. Decisions are in `*Rules`, signing in `*Signer`, checked indexes of a list in `ClientsById`, `TargetDomainsByName` and `TrustedDomainsByIssuer`.
- `modules/cats/<role>` and `modules/zio/<role>` hold what performs effects: the ports, the services that call the rules in order, the in-memory adapters, the HTTP adapters and the app. Neither depends on the other.
- Each version keeps one module per role, so ADR 12's boundaries still hold in both and are still checked by the compiler.
- The ZIO version is idiomatic ZIO: typed errors, layers, `zio.Config`, `ZIO.log`. Its packages and type names are those of the cats version; the module says which one it is.
- Both servers read the same environment variables and registrations file.
- `TokenExchangeRequest.target` becomes an enum of our own, `ExchangeTarget` (`ByResource`, `ByAudience`, `ByBoth`), instead of a cats `Ior`: it keeps what ADR 7 wanted, that a request without a target cannot be built, without cats in the rules.
- The outgoing zio-http client is our `verifyingClient`. zio-http's `Client.default` accepts any TLS certificate, and whoever can replace a fetched JWK Set can sign grants.

## Consequences

- A security check is changed in one place, for both versions.
- The order of the steps exists twice. The same test cases run against both versions, so a difference shows up as a failing test. A new case goes in both suites. The cases of the repositories are written once, in `testkit/*RepositoryCases`, and every repository runs them through `*RepositorySuite` or `*RepositorySpec`.
- An application depends on one version, never on both: the same class names would clash on its classpath.
- 22 modules instead of 8, and a longer build.
- A caller of the cats version that passed an `Ior` passes an `ExchangeTarget`.
- `authorizationServer` in sbt is now the shared registrations format. The runnable servers are `catsAuthorizationServer` and `zioAuthorizationServer`.
- A database or Redis adapter needs a version per library, or a library both can use.
- Supersedes ADR 7, and the module table of ADR 12.
