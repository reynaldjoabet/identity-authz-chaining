# Architecture decision records

| # | Decision | Status |
|---|---|---|
| 1 | [Record architecture decisions](0001-record-architecture-decisions.md) | accepted |
| 2 | [One sbt module per role, dependencies pointing inward](0002-modules-per-role.md) | superseded by 12, 13 |
| 3 | [Ports and adapters inside each module](0003-hexagonal-layout.md) | accepted; partly superseded by 12, 14 |
| 4 | [Enum for closed lists, refined type for open ones](0004-enum-or-refined-type.md) | accepted |
| 5 | [Names: `*Service`, `*Repository`, verbs for HTTP helpers](0005-naming-services-and-repositories.md) | accepted |
| 6 | [Domain models hold data and invariants, not rules](0006-no-logic-in-domain-models.md) | accepted |
| 7 | [The token exchange target is an `Ior[ResourceUri, Audience]`](0007-token-exchange-target-as-ior.md) | superseded by 16 |
| 8 | [Configuration from the environment and a registrations file, checked at startup](0008-configuration-from-environment.md) | accepted |
| 9 | [In-memory adapters first; one instance per authorization server](0009-in-memory-adapters-single-instance.md) | accepted |
| 10 | [TLS is ended in front of the servers](0010-tls-ended-in-front.md) | accepted |
| 11 | [`private[pkg]` per module; the root package rename is pending](0011-private-scope-and-root-package.md) | accepted |
| 12 | [Pure modules in the middle, one adapter module per technology](0012-modules-by-technology.md) | accepted; partly superseded by 14, 15, 16 |
| 13 | [One authorization server app; the registrations choose its grants](0013-one-authorization-server-app.md) | accepted |
| 14 | [Ports live in `service`, not in a folder of their own](0014-ports-next-to-services.md) | accepted |
| 15 | [The chaining client reaches HTTP through a port](0015-chaining-client-behind-a-port.md) | accepted |
| 16 | [The rules are written once, for a cats and a ZIO version](0016-rules-shared-by-cats-and-zio.md) | accepted |
| 17 | [Safe by default in production: development keys, addresses, shutdown](0017-checked-for-production.md) | accepted |
| 18 | [Limits on token requests and on the shutdown, pinned builds](0018-limits-and-pinned-builds.md) | accepted |

A new record takes the next number. To change a decision, add a record that supersedes the old one and mark the old
one `superseded by N`.
