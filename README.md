# identity-authz-chaining

A Scala 3 implementation of [RFC 10092][rfc], **OAuth Identity and Authorization Chaining Across
Domains** (Standards Track, December 2026).

When a request crosses from one trust domain into another, RFC 10092 carries **who the user is
and what they were allowed to do** across the boundary:

1. A client in domain A asks its own authorization server (AS) for a short-lived signed JWT
   addressed to domain B's AS (OAuth 2.0 Token Exchange, RFC 8693).
2. The client presents that JWT to B's AS with the `jwt-bearer` grant (RFC 7523).
3. B's AS checks it, maps the user to its own name for them, applies its own policy and returns
   an access token for B's APIs, with no refresh token.

Neither domain hands its own tokens to the other, and each keeps control of who may do what.

## Documentation

- [docs/identity-authz-chaining-explained.md](docs/identity-authz-chaining-explained.md): the
  flow step by step, with diagrams, the RFC's own example requests and responses, the checks each
  AS makes, the Appendix B variations, security considerations and what the RFC leaves open.
- [docs/use-cases.md](docs/use-cases.md): the five use cases the RFC documents (Appendix A), and,
  in a separate list, potential use cases that are not in the RFC.
- [docs/oauth-grants.md](docs/oauth-grants.md): every OAuth grant type, and which RFCs and drafts
  use JWT grants.
- [docs/comparison-with-wag.md](docs/comparison-with-wag.md): how identity chaining relates to the
  Workload Authorization Grant (WAG), and how an agent acting for a user might use both.

## Modules

There are two versions, one on cats-effect and http4s, one on ZIO and zio-http. The rules are written once, split by
role, with no effect library and no I/O. `modules/cats` and `modules/zio` hold only what performs effects: the services
that run the rules, the ports, the HTTP adapters and a runnable server. Neither depends on the other, so an
application pulls in one of them ([ADR 16](docs/adr/0016-rules-shared-by-cats-and-zio.md)).

Dependencies point inward: a role's module cannot reach any I/O library, and code that crosses roles does not compile
([ADR 12](docs/adr/0012-modules-by-technology.md)).

| Rules, in `modules/` | cats, in `modules/cats/` | ZIO, in `modules/zio/` | For |
|---|---|---|---|
| `core` | `core` | `core` | The shared domain and what every role uses: value types, OAuth vocabulary, token requests and responses, metadata, JWT signing and checks. Per version: the ports and the in-memory adapters |
| `client-authentication` | `client-authentication` | `client-authentication` | Client authentication at a token endpoint, and the client registrations |
| `token-exchange` | `token-exchange` | `token-exchange` | The domain A role: the token exchange that issues the JWT authorization grant (section 2.3) |
| `jwt-grant` | `jwt-grant` | `jwt-grant` | The domain B role: the access token request with the grant (section 2.4) |
| `chaining-client` | `chaining-client` | `chaining-client` | The client in domain A that chains to domain B (section 2.1) |
| `postgres` | `postgres` | `postgres` | The repositories on PostgreSQL. Shared: the tables, and the checks that turn a row into a domain value. Per version: the queries, with doobie and skunk, or with Magnum and Quill. The app doesn't use them yet ([README](modules/postgres/README.md)) |
| | `http` | `http` | HTTP adapters: outgoing calls and key fetching (`http.client`), the token endpoint, metadata, JWK Set and health routes (`http.server`) |
| `authorization-server` | `authorization-server` | `authorization-server` | The runnable AS: configuration, wiring, the HTTP server, `Main`. It serves the token exchange, the JWT grant or both, as its registrations say ([ADR 13](docs/adr/0013-one-authorization-server-app.md)). The shared part is the format of the registrations file |
| | `it/cats` | `it/zio` | End-to-end tests: the client chaining through both roles over an in-memory network |

`modules/redis` has no code yet: its README says which adapter goes there.

The root package is `identitychaining`. The cats and ZIO versions use the same packages and names:
`identitychaining.jwtgrant.service.AccessTokenService[F]` in `modules/cats` is
`identitychaining.jwtgrant.service.AccessTokenService` in `modules/zio`. So an application depends on one version, never
on both. In build.sbt the rules have the plain names
(`jwtGrant`), the versions a prefix (`catsJwtGrant`, `zioJwtGrant`; `zioCoreModule` and `zioHttpModule` for the two
names the libraries already have).

Inside every module the code is in ports and adapters ([ADR 3](docs/adr/0003-hexagonal-layout.md), [ADR 14](docs/adr/0014-ports-next-to-services.md)); for example:

```
modules/jwt-grant/src/main/scala/identitychaining/jwtgrant/                 the rules
├── domain/       TrustedDomain, ValidatedJwtAuthorizationGrant, ...    data and invariants
├── config/       JwtAuthorizationGrantConfig                           settings
├── service/      JwtAuthorizationGrantRules, AccessTokenRules, ...     decisions, as plain functions
└── persistence/  TrustedDomainsByIssuer                                the checked index of a list

modules/zio/jwt-grant/src/main/scala/identitychaining/jwtgrant/             the same tree in modules/cats
├── service/      AccessTokenService, ...                               runs the rules, in order
│                 TrustedDomainRepository                               what they need from outside
└── persistence/  InMemoryTrustedDomainRepository                       adapter, no library
```

Only the app's `wiring.Application` chooses adapters for the ports. The decisions behind the layout and the names are
in [docs/adr](docs/adr/README.md).

## What is implemented

Scala 3, nimbus-jose-jwt, jsoniter-scala and iron, with cats-effect and http4s (Ember) or ZIO and zio-http. Each file
holds one type and its companion; a refined type's iron constraint sits in the same file.

The names below are those of the cats version; the ZIO version has the same ones, except
where the table gives another. The ZIO services also have a `layer`, and fail with typed errors (`IO[OAuthError, A]`).

| Part | Where | What it does |
|---|---|---|
| Token exchange endpoint | `tokenexchange.service.TokenExchangeService` | AS of domain A (section 2.3): authenticates the client, checks the `subject_token` and that this client may use it (5.3), resolves `resource` or `audience` to one target domain of a `TargetDomainRepository`, narrows the scope, signs the JWT authorization grant |
| Subject tokens | `tokenexchange.service.SelfIssuedAccessTokenValidationService` | Accepts RFC 9068 access tokens A's AS issued itself; `SubjectTokenValidationService` is pluggable for other kinds |
| JWT authorization grant | `tokenexchange.service.JwtAuthorizationGrantIssuanceService` | `iss`, `sub`, one `aud` for B's AS, `iat`, `exp` (60 s, never past the `subject_token`), `jti`, `scope`, `client_id` (RFC 8693 4.3), transcribed claims |
| Grant validation | `jwtgrant.service.JwtAuthorizationGrantValidationService` | AS of domain B (section 2.4.2): the RFC 7523 section 3 checks, `typ`, algorithm, single `aud`, lifetime, single use by `jti` |
| Access token request with the grant | `jwtgrant.service.AccessTokenService` | Authenticates the client (5.5), validates the grant, maps the subject (MUST deny if unknown), applies policy, issues an access token with no refresh token (5.4) |
| Trusted domains | `jwtgrant.service.TrustedDomainRepository`, `core.service.KeyResolutionService` with `StaticKeyResolutionService` and `http.client.HttpKeyResolutionService` | Keys entered by hand or fetched from `jwks_uri` through RFC 8414 or OIDC metadata, cached, throttled, kept through outages |
| Claims transcription | `tokenexchange.service.ClaimsTranscriptionService`, `jwtgrant.service.SubjectTranscriptionService`, `jwtgrant.service.AuthorizationPolicyService` | Subject mapping, claim filtering and scope narrowing (section 2.5), on both sides |
| Client authentication | `clientauth.service.RegisteredClientAuthenticationService`, `clientauth.service.ClientRepository` | `client_secret_basic`, `client_secret_post`, `private_key_jwt` (with RFC 10070's `aud`), of the methods the config accepts |
| Token requests and responses | `core.domain.tokenexchange.TokenExchangeRequest` and `TokenExchangeResponse`, `core.domain.jwtgrant.AccessTokenRequest` and `AccessTokenResponse` | RFC 8693 sections 2.1 and 2.2.1 (the exchange; the grant comes back with `issued_token_type` JWT and `token_type` `N_A`), RFC 7523 section 2.1 and RFC 6749 section 5.1 (the access token, no refresh token); the client writes the requests and reads the responses, the endpoints the other way round |
| Metadata | `core.service.MetadataService`, `core.service.WellKnownService`, `core.domain.metadata.AuthorizationServerMetadata` | RFC 8414, with `identity_chaining_requested_token_types_supported` (section 3) on A's AS; only what this AS supports is published. The well-known URLs of RFC 8414 section 3, OIDC Discovery and RFC 9728 section 3 |
| Routes | `http.server.AuthorizationServerRoutes` | Token endpoint (dispatch by `grant_type`), metadata and JWK Set, at the URLs the metadata advertises |
| Client | `client.service.ChainingClientService`, `client.config.ChainingClientConfig` | Configured once with domain A's AS, its credentials and the credentials for each domain B; `chain` finds B's AS (static mapping, then RFC 9728), exchanges the token at A and presents the JWT authorization grant at B. `exchange` and `requestAccessToken` are the single steps |
| Discovery | `client.service.DiscoveryService` | RFC 9728 protected resource metadata and RFC 8414 AS metadata, giving a `RemoteAuthorizationServer` |
| Outgoing HTTP | `core.service.CommonHttpClient`, `http.client.Http4sCommonHttpClient` | The client sends its requests through the port ([ADR 15](docs/adr/0015-chaining-client-behind-a-port.md)), e.g. `Http4sCommonHttpClient.ember(config.timeout).map(ChainingClientService(config, _))`. Every call has a size limit and a timeout. `http.client.emberClient` is the http4s Ember client behind it and `HttpKeyResolutionService.ember`: per-request timeout, connection pool, no redirects. Hosts that resolve to loopback, link-local, metadata or (unless allowed) private addresses are not called (`core.http.OutgoingAddresses`, [ADR 17](docs/adr/0017-checked-for-production.md)); wrap a client of your own in `OutgoingAddressMiddleware`, or on ZIO give it `OutgoingAddressResolver`. Both adapters also take any http4s `Client`. On ZIO: `ZioHttpCommonHttpClient.live()`, and `http.client.verifyingClient` behind it. **Do not pass zio-http's `Client.default`: it accepts any TLS certificate** |
| Request ids | `core.http.RequestId`, `http.server.RequestIdMiddleware` | An `X-Request-Id` on every response, 404 and 500 included, and on every line logged for the request (`requestId`). The caller's id is kept if it is 1 to 128 letters, digits, `.`, `_` or `-`. Refused and failed requests are logged with method, path and status, never the query, headers or body |
| App | `authorizationserver.wiring.Application`, `authorizationserver.config.ServerSettings`, `authorizationserver.wiring.ServerLauncher` (ZIO: `HttpServer`), `authorizationserver.config.Registrations` | Configuration from the environment and a registrations file, checked before listening; the development keys are refused in production (`DeploymentRules`); the grants follow from the registered domains; health routes; graceful shutdown that first answers "not ready" |

### Choices on what the RFC leaves open

| Open point | Choice here |
|---|---|
| How B's AS learns A's keys (2.1) | Either: `KeySource.Static` or `KeySource.Remote` (JWK Set URL, or `jwks_uri` from A's metadata) |
| The grant's `typ` | None defined by the RFC, so `JWT` by default; B refuses every explicit type unless configured (`ExpectedJwtType`), so an access token, a WAG or an ID-JAG is never taken for the grant |
| `jti` and replay (5.5) | A always sends a `jti`; B requires one by default and accepts each once (`InMemoryReplayProtectionService`, one per instance) |
| Lifetimes | Grant 60 s, access token 5 minutes, both configurable |
| Client authentication | Required at both ASes by default (5.1, 5.3, 5.5) |
| Scope nobody granted (2.5) | If neither the incoming token or grant nor the domain's `scopes` lists any, a request for a scope is refused (`invalid_scope`) |
| `resource` at B | Required, because the access token needs an `aud` (RFC 9068); a library user can set `defaultAudience` instead. Either way it must be among the domain's `resources`, if it lists any |
| Claim names (2.5) | Nothing forwarded unless listed per domain (`forwardClaims`, `copyClaims`); registered claims can't be listed (`ExtraClaimName`) |

### Not implemented

- Appendix B.3 (`requested_cnf`, DPoP- or mTLS-bound tokens) and the `jwt-dpop` grant.
- `actor_token` (delegation): it is refused rather than ignored.
- A shared replay store for several instances: implement `ReplayProtectionService` on e.g. Redis (see
  [modules/redis](modules/redis/README.md)). Until then each AS runs as one instance
  ([ADR 9](docs/adr/0009-in-memory-adapters-single-instance.md)).
- Database-backed registrations in the app: the repositories exist ([modules/postgres](modules/postgres/README.md)), but
  the app still reads its registrations from the file.

## Build and test

Requires a JDK, sbt 2.1.3 and, for the tests, a running Docker. The project uses Scala 3.9.0 with strict compiler options
(`-language:strictEquality`, `-Wvalue-discard`, `-Wnonunit-statement`).

```sh
sbt --client compile
sbt --client test                # every module
sbt --client jwtGrant/test       # the rules of one role: core, clientAuthentication, tokenExchange, jwtGrant,
                                 #   chainingClient, authorizationServer
sbt --client catsJwtGrant/test   # one role on cats: catsCore, ..., catsHttp, catsAuthorizationServer, catsIt
sbt --client zioJwtGrant/test    # one role on ZIO: zioCoreModule, ..., zioHttpModule, zioAuthorizationServer, zioIt
sbt --client scalafmtCheckAll
```

## Run

The AS reads its settings from environment variables (`ServerSettings`) and its registrations from the JSON file named
by `REGISTRATIONS_FILE` (`Registrations`). Listing `target_domains` turns on the token exchange, `trusted_domains` the
JWT grant. A configuration error is logged in one line and the process exits with status 1.

It runs as in production unless `ENVIRONMENT=development` is set: the keys and the client secret of `deploy/local` are
then refused. If the other domains are on a private network, set `ALLOW_PRIVATE_NETWORKS=true`, or their keys are not
fetched. On SIGTERM `/health/ready` answers 503 for `SHUTDOWN_DRAIN_SECONDS` (5) while the server goes on answering, then
requests in flight get up to 20 seconds. The process ends 3 seconds after that even if something hangs, so after 28 in
all; let the orchestrator wait longer (Kubernetes waits 30). At most `MAX_TOKEN_REQUESTS` (256) token requests are
answered at the same time, and one more gets 503 with `Retry-After`.

The cats and the ZIO server read the same settings and the same file, and answer alike; run either.

```sh
sbt --client catsAuthorizationServer/Docker/publishLocal
docker compose up      # the same image as domain A on localhost:8081 and as domain B on localhost:8082

# or the ZIO server
sbt --client zioAuthorizationServer/Docker/publishLocal
AS_IMAGE=authorization-server-zio docker compose up
```

`sbt --client catsAuthorizationServer/stage` builds a start script under
`target/out/jvm/scala-3.9.0/authorization-server/universal/stage/bin/` instead (`zioAuthorizationServer/stage`: under
`authorization-server-zio`). The development configuration and a
walk through the chain with curl are in [deploy/local](deploy/local/README.md); its keys are public and for local use
only.

[rfc]: https://www.rfc-editor.org/rfc/rfc10092.html
