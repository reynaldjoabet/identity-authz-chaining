# redis (not built yet)

The future adapter module for Redis. It is not in `build.sbt` until its first adapter is written; this file says
what goes in it. It has the ports of one effect library, so it becomes `modules/cats/redis`, `modules/zio/redis` or both
([ADR 16](../../docs/adr/0016-rules-shared-by-cats-and-zio.md)); the names below are those of the cats version.

| Adapter | Port | For |
|---|---|---|
| `RedisReplayProtectionService` | `core.service.ReplayProtectionService` | several instances of an AS behind a load balancer, sharing one replay store |

Until it exists, each AS runs as one instance with `core.inmemory.InMemoryReplayProtectionService`
([ADR 9](../../docs/adr/0009-in-memory-adapters-single-instance.md)).

## What goes in it

- `firstUse(namespace, jti, acceptedUntil, now)` is one `SET <key> 1 NX PXAT <acceptedUntil in ms>`: `OK` the first
  time and nothing after, atomically across instances, and Redis drops the key when it expires.
- Key: `replay:<namespace>:<jti>`, with the namespace and jti escaped or hashed so neither can contain the separator.
- If Redis cannot be reached, refuse the JWT: a store that accepts everything when it is down protects nothing.
  Today the port returns `F[Boolean]` (`UIO[Boolean]` on ZIO), so a failure is raised in `F` (a defect on ZIO) and
  the client gets a 500. With this adapter,
  let the port report "store unavailable" too, and have the services answer it with `temporarily_unavailable` (503
  and `Retry-After`), as they already do for keys that cannot be fetched (`OAuthError.keysUnavailable`).
- Depends on `catsCore` or `zioCoreModule` and a Redis client (e.g. redis4cats, zio-redis); nothing else depends on it but the app, which chooses it in
  `wiring.Application` with the connection settings from the environment.
- Test it against a real Redis (Testcontainers), in `it/cats` or `it/zio`.
