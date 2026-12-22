# 17. Safe by default in production: development keys, addresses, shutdown

Status: accepted, 2026-12-23

## Context

ADR 8 checks that the configuration can be read. Three things could still go wrong in a deployment without an error:

- The private keys in `deploy/local` are published with the source. A server started with them works, and anyone can sign tokens as it. The same goes for a trusted domain registered with one of them.
- `issuer_metadata` lets the other domain name the `jwks_uri`, and discovery lets a protected resource name an authorization server. Either could point a request at this server's own network or the cloud's metadata service (server-side request forgery).
- On SIGTERM the server stopped listening at once, while the load balancer went on sending requests until its next check.

## Decision

- `ENVIRONMENT` is `production` unless set to `development`. In production the server does not start if its signing key, a registered key or a client secret is one of those in `deploy/local` (`DeploymentRules`). Keys are recognised by thumbprint, not by `kid`. Every problem is named at once. We did not choose a setting that turns the check on, because the deployment that forgets it is the one that needs it.
- Requests to other parties go to public addresses only (`OutgoingAddresses`). `ALLOW_PRIVATE_NETWORKS=true` adds the private ranges. Loopback, link-local, reserved and metadata addresses are never called. The check is on the addresses a name resolves to, because a public name can point anywhere:
  - on ZIO inside the client's name resolver, so the client connects to the addresses that were checked;
  - on http4s just before the request, because Ember takes no resolver. It looks the name up again, and gets the same answer from the JVM's cache (30 seconds).
- On SIGTERM `/health/ready` answers 503 for `SHUTDOWN_DRAIN_SECONDS` (5 by default) while the server goes on answering. Then it stops as before, with up to 20 seconds for requests in flight. `/health/live` stays 200, so the process is not restarted meanwhile.

## Consequences

- An existing deployment whose other domains are on a private network must set `ALLOW_PRIVATE_NETWORKS=true`, or fetching their keys fails.
- Keys fetched from another party are not compared with the development keys: they are not known when the server starts.
- On http4s, the JVM property `networkaddress.cache.ttl` must not be 0, or the second lookup could give another address than the one checked.
- Stopping takes 5 seconds longer. The orchestrator must wait for the drain and the 20 seconds together.
