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

## Planned scope

| Part | Role in the RFC |
|---|---|
| Token exchange endpoint | AS of domain A: checks the client and its `subject_token`, issues the JWT grant (section 2.3) |
| Grant validator and token endpoint | AS of domain B: validates the grant, maps the subject, issues the access token (section 2.4) |
| Trusted domains | B's list of trusted ASes of other domains, with keys configured or fetched from `jwks_uri` |
| Client | Discovery of B's AS (RFC 9728), the exchange at A and the redemption at B |
| Claims transcription | Pluggable subject mapping, claim filtering and scope narrowing (section 2.5) |
| Metadata | `identity_chaining_requested_token_types_supported` (section 3) |
| http4s routes | Token endpoints for both roles |

## Build and test

Requires a JDK and sbt 2.1.3. The project uses Scala 3.9.0 with strict compiler options
(`-language:strictEquality`, `-Wvalue-discard`, `-Wnonunit-statement`).

```sh
sbt --client compile
sbt --client test
```

[rfc]: https://www.rfc-editor.org/rfc/rfc10092.html
