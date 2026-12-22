package identitychaining.core.inmemory

import cats.effect.{Ref, Sync}
import cats.syntax.all.*
import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.replay.UsedJwtIds
import identitychaining.core.service.ReplayProtectionService

/** In-process [[identitychaining.core.service.ReplayProtectionService]], so one per AS: behind a load balancer, several
  * instances need a shared one instead (e.g. Redis `SET key value NX PX`), or a JWT could be used once on each.
  *
  * Entries are dropped once the JWT would be refused as expired anyway.
  */
final class InMemoryReplayProtectionService[F[_]] private (used: Ref[F, UsedJwtIds])
    extends ReplayProtectionService[F] {

  def firstUse(namespace: String, jti: JwtId, acceptedUntil: Instant, now: Instant): F[Boolean] =
    used.modify(_.use(namespace, jti, acceptedUntil, now))
}

object InMemoryReplayProtectionService {

  /** An empty store. */
  def make[F[_]: Sync]: F[ReplayProtectionService[F]] =
    Ref.of[F, UsedJwtIds](UsedJwtIds.empty).map(InMemoryReplayProtectionService[F](_))
}
