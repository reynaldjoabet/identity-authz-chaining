# 18. Limits on token requests and on the shutdown, pinned builds

Status: accepted, 2026-12-23

## Context

- Every token request checks and makes signatures. Nothing limited how many were worked on at once, so a burst made all of them slow, until clients gave up on answers the server was still computing.
- ADR 17 limits the drain and the requests in flight, but not what is closed after them. Cats Effect and ZIO both wait for that without a limit by default, so one step that hangs keeps the process until it is killed.
- The workflows named actions by tag (`@v7`), and a tag can be moved to other code. The Docker base image had the same problem. GitHub cannot read an sbt build, so it could not report a library with a known vulnerability.

## Decision

- At most `MAX_TOKEN_REQUESTS` (256 by default) token requests are answered at the same time, over both grants (`TokenRequestLimiter`). One more gets 503 `temporarily_unavailable` with `Retry-After: 1` at once. There is no queue, because a queue only moves the waiting.
- The limit is around the grant services, not the HTTP server. A request counts once its body has been read, so slow uploads take no places, and the health routes, the metadata and the JWK Set are never refused. http4s has a middleware that counts whole requests; slow uploads could use up that limit.
- The whole shutdown has a limit: the drain, 20 seconds for requests in flight and 3 seconds for the rest (`ShutdownLimit`), 28 by default.
- Actions are pinned to a commit, and Dependabot proposes updates. The Docker base image is pinned to a digest in `build.sbt`. A workflow sends the resolved libraries to GitHub on every push to `main`.

## Consequences

- 256 is a starting value, not a measured one. Measure with the real hardware and key type, then set it.
- The limit is per instance and does not tell clients apart: one busy client can use all the places. Limits per client belong in the gateway in front.
- Whoever sets a longer drain must also make the orchestrator wait longer.
- Nothing updates the base image digest. Security fixes to Java and the system libraries arrive only when someone changes it.
- Alerts for libraries appear only once Dependabot alerts are turned on in the repository's settings.
