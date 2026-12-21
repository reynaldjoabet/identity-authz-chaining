package identitychaining.core.inmemory

import cats.effect.{Ref, Sync}
import cats.syntax.all.*
import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.service.ports.ReplayProtectionService

/** In-process [[identitychaining.core.service.ports.ReplayProtectionService]], so one per AS: behind a load balancer,
  * several instances need a shared one instead (e.g. Redis `SET key value NX PX`), or a JWT could be used once on each.
  *
  * Entries are dropped once the JWT would be refused as expired anyway, in one sweep at most once a second rather than
  * on every request. Only JWTs whose signature verified are recorded, so the store holds no more than the trusted
  * parties issue.
  */
final class InMemoryReplayProtectionService[F[_]] private (ref: Ref[F, InMemoryReplayProtectionService.Seen])
    extends ReplayProtectionService[F] {
  import InMemoryReplayProtectionService.Seen

  def firstUse(namespace: String, jti: JwtId, acceptedUntil: Instant, now: Instant): F[Boolean] =
    ref.modify { s =>
      val sweep = !now.isBefore(s.nextSweep)
      val live  = if (sweep) s.until.filter { case (_, u) => u.isAfter(now) } else s.until
      val next  = if (sweep) now.plusSeconds(1) else s.nextSweep
      val key   = (namespace, jti)
      // An entry the sweep has not reached yet may have expired: it does not count.
      if (live.get(key).exists(_.isAfter(now))) (Seen(live, next), false)
      else (Seen(live.updated(key, acceptedUntil), next), true)
    }
}

object InMemoryReplayProtectionService {

  /** An empty store. */
  def make[F[_]: Sync]: F[ReplayProtectionService[F]] =
    Ref.of[F, Seen](Seen(Map.empty, Instant.MIN)).map(new InMemoryReplayProtectionService[F](_))

  private final case class Seen(until: Map[(String, JwtId), Instant], nextSweep: Instant)
}
