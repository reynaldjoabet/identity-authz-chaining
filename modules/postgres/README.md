# postgres (not built yet)

The future adapter module for PostgreSQL. It is not in `build.sbt` until its first adapter is written; this file says
what goes in it. It has the ports of one effect library, so it becomes `modules/cats/postgres`, `modules/zio/postgres`
or both ([ADR 16](../../docs/adr/0016-rules-shared-by-cats-and-zio.md)); the names below are those of the cats version.

| Adapter | Port | Table |
|---|---|---|
| `PostgresClientRepository` | `clientauth.service.ClientRepository` | `registered_client` |
| `PostgresTargetDomainRepository` | `tokenexchange.service.TargetDomainRepository` | `target_domain`, `target_domain_resource`, `target_domain_audience` |
| `PostgresTrustedDomainRepository` | `jwtgrant.service.TrustedDomainRepository` | `trusted_domain` |

Until it exists, registrations come from the registrations file, through the `InMemory*Repository` adapters in each
feature module's `persistence` package.

## What goes in it

- `registered_client`: `client_id` (primary key), `secret_sha256` or `keys` (JSON), `allow_post`, `created_at`,
  `disabled_at`. `find(id)` is one `SELECT` by primary key that skips disabled clients.
- `target_domain`: `id` (primary key), `issuer`, `audience_token_endpoint`, `allowed_clients`, `scopes`,
  `forward_claims`. Each `resource` and `audience` value in its own table with a UNIQUE constraint, so one value can
  never name two domains. `forResource` and `forAudience` are one `SELECT` joining the value table.
- `trusted_domain`: `id` (primary key), `issuer` (UNIQUE), `keys` (JSON: `jwks`, `jwks_uri` or `issuer_metadata`),
  `jwt_type`, `scopes`, `resources`, `copy_claims`. `forIssuer` is one `SELECT` by the unique issuer.
- The checks the `InMemory*Repository.apply` methods make become constraints, so a bad write fails in the database
  rather than at the next restart.
- The services call the ports on every token request: cache reads for a few seconds if the database is remote, short
  enough that disabling an entry takes effect quickly.
- Schema migrations (e.g. Flyway) in `src/main/resources/db/migration`.
- Depends on that version's `client-authentication`, `token-exchange` and `jwt-grant`, and a database library (e.g.
  skunk or doobie, or zio-jdbc);
  only the app depends on it, and chooses it in `wiring.Application` with the connection settings from the
  environment.
- Test it against a real Postgres (Testcontainers), in `it/cats` or `it/zio`, with the tests every repository must
  pass: extend `ClientRepositorySuite`, `TargetDomainRepositorySuite` and `TrustedDomainRepositorySuite` (`*Spec` on
  ZIO) and have `repositoryOf` write the given entries to empty tables. They cover what a database can get wrong: ids
  that differ only in case or a trailing space, an empty limit read back as no limit, and a field that is not stored.
