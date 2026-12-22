package identitychaining.zio.core.inmemory

import java.time.Instant
import zio.{Ref, UIO, ULayer, ZLayer}

import identitychaining.core.domain.*
import identitychaining.core.replay.UsedJwtIds
import identitychaining.zio.core.service.ReplayProtectionService

/** In-process [[identitychaining.zio.core.service.ReplayProtectionService]], so one per AS: behind a load balancer,
  * several instances need a shared one instead (e.g. Redis `SET key value NX PX`), or a JWT could be used once on each.
  *
  * Entries are dropped once the JWT would be refused as expired anyway.
  */
final class InMemoryReplayProtectionService private (used: Ref[UsedJwtIds]) extends ReplayProtectionService {

  def firstUse(namespace: String, jti: JwtId, acceptedUntil: Instant, now: Instant): UIO[Boolean] =
    used.modify(_.use(namespace, jti, acceptedUntil, now).swap)
}

object InMemoryReplayProtectionService {

  /** An empty store. */
  val make: UIO[ReplayProtectionService] = Ref.make(UsedJwtIds.empty).map(InMemoryReplayProtectionService(_))

  val layer: ULayer[ReplayProtectionService] = ZLayer(make)
}
