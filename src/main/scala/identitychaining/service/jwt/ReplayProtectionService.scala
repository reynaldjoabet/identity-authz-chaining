package identitychaining.service.jwt

import cats.Applicative
import cats.effect.{Ref, Sync}
import cats.syntax.all.*
import java.time.Instant

import identitychaining.model.*

/** Single use of a JWT by `jti` (RFC 7523 section 3 item 7; RFC 10092 section 5.5).
  *
  * A `jti` is only unique per issuer, so each is kept with a namespace: the trusted domain for a JWT grant, the client
  * for a client assertion.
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

object ReplayProtectionService {

  def disabled[F[_]: Applicative]: ReplayProtectionService[F] =
    (_: String, _: JwtId, _: Instant, _: Instant) => true.pure[F]

  /** In-process store, so one per AS: behind a load balancer, several instances need a shared one instead (e.g. Redis
    * `SET key value NX PX`), or a JWT could be used once on each.
    *
    * Entries are dropped once the JWT would be refused as expired anyway, in one sweep at most once a second rather
    * than on every request. Only JWTs whose signature verified are recorded, so the store holds no more than the
    * trusted parties issue.
    */
  def inMemory[F[_]: Sync]: F[ReplayProtectionService[F]] =
    Ref.of[F, Seen](Seen(Map.empty, Instant.MIN)).map {
      ref => (namespace: String, jti: JwtId, until: Instant, now: Instant) =>
        ref.modify { s =>
          val sweep = !now.isBefore(s.nextSweep)
          val live  = if (sweep) s.until.filter { case (_, u) => u.isAfter(now) } else s.until
          val next  = if (sweep) now.plusSeconds(1) else s.nextSweep
          val key   = (namespace, jti)
          // An entry the sweep has not reached yet may have expired: it does not count.
          if (live.get(key).exists(_.isAfter(now))) (Seen(live, next), false)
          else (Seen(live.updated(key, until), next), true)
        }
    }

  private final case class Seen(until: Map[(String, JwtId), Instant], nextSweep: Instant)
}
