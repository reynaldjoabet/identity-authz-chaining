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

Each role is its own sbt module, so a deployment depends only on what it runs: a workload that chains needs only the
client, and each authorization server needs only its own side.

| Module | Artifact | Depends on | For |
|---|---|---|---|
| `modules/core` | `identity-authz-chaining-core` | | The protocol every role shares: value types, OAuth vocabulary, the token requests and responses, metadata documents, JWT handling, outgoing HTTP |
| `modules/server` | `identity-authz-chaining-server` | core | What both authorization servers need: client authentication, key resolution, replay protection, metadata, the http4s routes |
| `modules/authorization-server-a` | `identity-authz-chaining-authorization-server-a` | server | Domain A's AS: the token exchange that issues the JWT authorization grant (section 2.3) |
| `modules/authorization-server-b` | `identity-authz-chaining-authorization-server-b` | server | Domain B's AS: the access token request with the grant (section 2.4) |
| `modules/client` | `identity-authz-chaining-client` | core | The client in domain A that chains to domain B (section 2.1) |
| `tests` | not published | all | End-to-end tests: the client chaining through both servers over an in-memory network |

The client does not depend on either server, and neither server on the other: code that crosses those lines does not
compile. Inside each module the code is in layers, `model`, `config`, `repository`, `service` and `http`, which depend
on each other in that order and never back. Each module's tests can use the test kits of the modules it depends on.

## What is implemented

Package `identitychaining`, Scala 3, on cats-effect, http4s (Ember for outgoing calls), nimbus-jose-jwt, jsoniter-scala
and iron. Each file holds one type and its companion; a refined type's iron constraint sits in the same file.

| Part | Where | What it does |
|---|---|---|
| Token exchange endpoint | `service.tokenexchange.TokenExchangeService` | AS of domain A (section 2.3): authenticates the client, checks the `subject_token` and that this client may use it (5.3), resolves `resource` or `audience` to one target domain of a `TargetDomainRepository`, narrows the scope, signs the JWT authorization grant |
| Subject tokens | `service.tokenexchange.SelfIssuedAccessTokenValidationService` | Accepts RFC 9068 access tokens A's AS issued itself; `SubjectTokenValidationService` is pluggable for other kinds |
| JWT authorization grant | `service.tokenexchange.JwtAuthorizationGrantIssuanceService` | `iss`, `sub`, one `aud` for B's AS, `iat`, `exp` (60 s, never past the `subject_token`), `jti`, `scope`, `client_id` (RFC 8693 4.3), transcribed claims |
| Grant validation | `service.jwtgrant.JwtAuthorizationGrantValidationService` | AS of domain B (section 2.4.2): the RFC 7523 section 3 checks, `typ`, algorithm, single `aud`, lifetime, single use by `jti` |
| Access token request with the grant | `service.jwtgrant.AccessTokenService` | Authenticates the client (5.5), validates the grant, maps the subject (MUST deny if unknown), applies policy, issues an access token with no refresh token (5.4) |
| Trusted domains | `repository.TrustedDomainRepository`, `service.keys.KeyResolutionService` | Keys entered by hand or fetched from `jwks_uri` through RFC 8414 or OIDC metadata, cached, throttled, kept through outages |
| Claims transcription | `service.tokenexchange.ClaimsTranscriptionService`, `service.jwtgrant.SubjectTranscriptionService`, `service.jwtgrant.AuthorizationPolicyService` | Subject mapping, claim filtering and scope narrowing (section 2.5), on both sides |
| Client authentication | `service.clientauth.RegisteredClientAuthenticationService`, `repository.ClientRepository` | `client_secret_basic`, `client_secret_post`, `private_key_jwt` (with RFC 10070's `aud`), of the methods the config accepts |
| Token requests and responses | `model.tokenexchange.TokenExchangeRequest` and `TokenExchangeResponse`, `model.jwtgrant.AccessTokenRequest` and `AccessTokenResponse` | RFC 8693 sections 2.1 and 2.2.1 (the exchange; the grant comes back with `issued_token_type` JWT and `token_type` `N_A`), RFC 7523 section 2.1 and RFC 6749 section 5.1 (the access token, no refresh token); the client writes the requests and reads the responses, the endpoints the other way round |
| Metadata | `service.metadata.MetadataService`, `service.metadata.WellKnownService`, `model.metadata.AuthorizationServerMetadata` | RFC 8414, with `identity_chaining_requested_token_types_supported` (section 3) on A's AS; only what this AS supports is published. The well-known URLs of RFC 8414 section 3, OIDC Discovery and RFC 9728 section 3 |
| http4s routes | `http.server.AuthorizationServerRoutes` | Token endpoint (dispatch by `grant_type`), metadata and JWK Set, at the URLs the metadata advertises |
| Client | `service.client.ChainingClientService`, `config.ChainingClientConfig` | Configured once with domain A's AS, its credentials and the credentials for each domain B; `chain` finds B's AS (static mapping, then RFC 9728), exchanges the token at A and presents the JWT authorization grant at B. `exchange` and `requestAccessToken` are the single steps |
| Discovery | `service.client.DiscoveryService` | RFC 9728 protected resource metadata and RFC 8414 AS metadata, giving a `RemoteAuthorizationServer` |
| Outgoing HTTP | `http.client` package (`http/client/package.scala`) | Every outgoing call goes through `getJson` and `postForm`, under a size limit and a timeout; `http.client.emberClient` is the http4s Ember client used by `ChainingClientService.ember`, `DiscoveryService.ember` and `KeyResolutionService.ember`: per-request timeout, connection pool, no redirects. All three also take any http4s `Client` |

### Choices on what the RFC leaves open

| Open point | Choice here |
|---|---|
| How B's AS learns A's keys (2.1) | Either: `KeySource.Static` or `KeySource.Remote` (JWK Set URL, or `jwks_uri` from A's metadata) |
| The grant's `typ` | None defined by the RFC, so `JWT` by default; B refuses every explicit type unless configured (`ExpectedJwtType`), so an access token, a WAG or an ID-JAG is never taken for the grant |
| `jti` and replay (5.5) | A always sends a `jti`; B requires one by default and accepts each once (`ReplayProtectionService.inMemory`, one per instance) |
| Lifetimes | Grant 60 s, access token 5 minutes, both configurable |
| Client authentication | Required at both ASes by default (5.1, 5.3, 5.5) |
| Claim names (2.5) | Nothing forwarded unless listed per domain (`forwardClaims`, `copyClaims`); registered claims can't be listed (`ExtraClaimName`) |

### Not implemented

- Appendix B.3 (`requested_cnf`, DPoP- or mTLS-bound tokens) and the `jwt-dpop` grant.
- `actor_token` (delegation): it is refused rather than ignored.
- A shared replay store for several instances: implement `ReplayProtectionService` on e.g. Redis.

## Build and test

Requires a JDK and sbt 2.1.3. The project uses Scala 3.9.0 with strict compiler options
(`-language:strictEquality`, `-Wvalue-discard`, `-Wnonunit-statement`).

```sh
sbt --client compile
sbt --client test                # every module
sbt --client client/test         # one module: core, server, authorizationServerA, authorizationServerB, client, tests
sbt --client scalafmtCheckAll
```

[rfc]: https://www.rfc-editor.org/rfc/rfc10092.html
