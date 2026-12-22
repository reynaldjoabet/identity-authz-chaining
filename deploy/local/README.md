# Local configuration

Configuration for running the authorization server twice on one machine, as domain A and as domain B, with
`docker compose up` or from sbt. It is for development only: **the private keys in `app.env` are in this repository, so they protect nothing.**
The server refuses to start with these keys, or with this client secret, unless `ENVIRONMENT=development` is set, as it
is in `app.env`. Never set it on a server others can reach. A key or secret added here must be added to
`DeploymentRules` too; its test fails for a forgotten signing key.

| File | Read by | Holds |
|---|---|---|
| `domain-a/app.env` | domain A's AS | `ISSUER`, `SIGNING_KEY` (key `dev-a-1`), `REGISTRATIONS_FILE`, `LOG_LEVEL`, `ENVIRONMENT`, `SHUTDOWN_DRAIN_SECONDS` |
| `domain-a/registrations.json` | domain A's AS | client `client-a`; domain B in `target_domains`, so it serves the token exchange |
| `domain-b/app.env` | domain B's AS | `ISSUER`, `SIGNING_KEY` (key `dev-b-1`), `REGISTRATIONS_FILE`, `LOG_LEVEL`, `ENVIRONMENT`, `SHUTDOWN_DRAIN_SECONDS` |
| `domain-b/registrations.json` | domain B's AS | client `client-a`; domain A in `trusted_domains` with A's public key, so it serves the JWT grant |

A domain whose users both go out and come in lists both `target_domains` and `trusted_domains`, and serves both
grants from one token endpoint.

The client secret of `client-a` is `dev-secret-client-a`; the files hold only its SHA-256.

The cats and the ZIO server read the same files. Every setting is described in `ServerSettings` (environment variables,
in `modules/cats/authorization-server/.../config` or `modules/zio/...`) and in `Registrations` (the JSON file, in
`modules/authorization-server/.../config`). Elsewhere, take `SIGNING_KEY` from a secret store, give each domain's
keys as `jwks_uri` or `issuer_metadata` so they can rotate, and put the registrations file in a config map or move
the registrations to a database (see `modules/postgres/README.md`).

## Try the chain

A only exchanges access tokens it issued itself, which no endpoint here issues: sign one with A's key from `app.env`
(an RFC 9068 `at+jwt` with `iss` `https://as.a.example`, `client_id` `client-a` and `scope` `read`, the only scope both
registrations allow), then:

```sh
# 1. At A: exchange the access token for a JWT authorization grant for B.
curl -u client-a:dev-secret-client-a localhost:8081/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token="$ACCESS_TOKEN" \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  --data-urlencode resource=https://as.b.example

# 2. At B: present the grant for an access token for B's API. `resource` is required: it becomes the token's `aud`.
curl -u client-a:dev-secret-client-a localhost:8082/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  --data-urlencode assertion="$GRANT" \
  --data-urlencode resource=https://api.b.example/
```

Each also serves `/.well-known/oauth-authorization-server`, `/jwks`, `/health/live` and `/health/ready`.
