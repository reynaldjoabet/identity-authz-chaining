# postgres

The repositories on PostgreSQL. Each of the three ports has one adapter per database library, so that the libraries can
be compared on the same code. The app doesn't use any of them yet: registrations come from the registrations file,
through the `InMemory*Repository` adapters.

| Port | cats, in `modules/cats/postgres` | ZIO, in `modules/zio/postgres` | Tables |
|---|---|---|---|
| `clientauth.service.ClientRepository` | `DoobieClientRepository`, `SkunkClientRepository` | `MagnumClientRepository`, `QuillClientRepository` | `registered_client` |
| `tokenexchange.service.TargetDomainRepository` | `DoobieTargetDomainRepository`, `SkunkTargetDomainRepository` | `MagnumTargetDomainRepository`, `QuillTargetDomainRepository` | `target_domain`, `target_domain_resource`, `target_domain_audience`, read through the view `named_target_domain` |
| `jwtgrant.service.TrustedDomainRepository` | `DoobieTrustedDomainRepository`, `SkunkTrustedDomainRepository` | `MagnumTrustedDomainRepository`, `QuillTrustedDomainRepository` | `trusted_domain` |

This module holds what all of them share, with no effect library and no database library:

- `src/main/resources/db/migration/V1__registrations.sql`: the tables. The checks that the `InMemory*Repository.apply`
  methods make are constraints, so a bad write fails in the database. The file name is the one Flyway expects, but
  nothing here runs it: the application's migrations do.
- `src/main/resources/db/application-user.sql`: the user the server connects as. It may only read these tables, and its
  queries have a time limit. Run it once, after the migrations.
- `RegisteredClientRow`, `TargetDomainRow`, `TrustedDomainRow`: a row. Its columns are iron types already (`IssuerId`,
  `List[Scope]`), and `toDomain` checks what one column can't show: that exactly one key source is set.
- `Columns`: the checks behind the codecs. iron has codecs for doobie and skunk. Those for Magnum and Quill, for
  `text[]`, JWK Sets and secret hashes are in each version's `*Codecs`.

A stored value that breaks its rule fails the request. It is never taken for "not found".

## Before using them

- Choose one library per version and delete the other one's adapters and dependencies. Then choose the adapters in the
  app's `wiring.Application`, with the connection settings from its configuration.
- The services call the repositories on every token request. If the database is far away, cache reads for a few seconds:
  short enough that disabling an entry takes effect quickly.
- Magnum and Quill can't stop a running query when its fiber is interrupted, so a timeout in ZIO doesn't end the wait.
  The `statement_timeout` in `application-user.sql` does.
- Connect as `authorization_server`, the user of `application-user.sql`, never as the owner of the tables.
- Use a small connection pool: 2 to 4 connections per CPU of the database, for all servers together, is a place to start.
  Limit the wait for a connection to less than the time a token request may take.

## Tests

Every adapter passes the same tests as the in-memory one (`ClientRepositorySuite`, `TargetDomainRepositorySuite`,
`TrustedDomainRepositorySuite`, and `*Spec` on ZIO), against a real PostgreSQL. The tests start it themselves
(`TestDatabase`) in Docker, which must be running, and give each test a database of its own. The
repositories connect as `authorization_server`, so a missing right fails a test. `RegistrationsSchemaSuite` tests the
tables and that user.
