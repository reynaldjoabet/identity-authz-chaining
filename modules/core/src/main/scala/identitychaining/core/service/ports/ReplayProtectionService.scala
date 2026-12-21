package identitychaining.core.service.ports

import java.time.Instant

import identitychaining.core.domain.*

/** Single use of a JWT by `jti` (RFC 7523 section 3 item 7; RFC 10092 section 5.5).
  *
  * A `jti` is only unique per issuer, so each is kept with a namespace: the trusted domain for a JWT grant, the client
  * for a client assertion.
  *
  * A port: [[identitychaining.core.inmemory.InMemoryReplayProtectionService]] serves one instance; several instances
  * behind a load balancer need a shared store (see `modules/redis/README.md`).
  */
trait ReplayProtectionService[F[_]] {

  /** True the first time this (namespace, jti) is seen before `acceptedUntil`.
    *
    * @param acceptedUntil
    *   when this AS stops accepting the JWT: its `exp` plus the allowed clock skew. The jti MUST be remembered until
    *   then, not just until `exp`, or the JWT could be used again in between.
    */
  def firstUse(namespace: String, jti: JwtId, acceptedUntil: Instant, now: Instant): F[Boolean]
}
