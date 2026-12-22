package identitychaining.core.replay

import java.time.Instant

import identitychaining.core.domain.JwtId

/** The JWTs used so far, for the in-memory `ReplayProtectionService` of each effect library.
  *
  * Entries are dropped once the JWT would be refused as expired anyway, in one sweep at most once a second rather than
  * on every request. Only JWTs whose signature verified are recorded, so the store holds no more than the trusted
  * parties issue.
  */
private[identitychaining] final case class UsedJwtIds(until: Map[(String, JwtId), Instant], nextSweep: Instant) {

  /** What to keep after this use, and whether it is the first one. */
  def use(namespace: String, jti: JwtId, acceptedUntil: Instant, now: Instant): (UsedJwtIds, Boolean) = {
    val sweep = !now.isBefore(nextSweep)
    val live  = if (sweep) until.filter { case (_, u) => u.isAfter(now) } else until
    val next  = if (sweep) now.plusSeconds(1) else nextSweep
    val key   = (namespace, jti)
    // An entry the sweep has not reached yet may have expired: it does not count.
    if (live.get(key).exists(_.isAfter(now))) (UsedJwtIds(live, next), false)
    else (UsedJwtIds(live.updated(key, acceptedUntil), next), true)
  }
}

private[identitychaining] object UsedJwtIds {
  val empty: UsedJwtIds = UsedJwtIds(Map.empty, Instant.MIN)
}
