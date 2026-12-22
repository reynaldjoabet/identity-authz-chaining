package identitychaining.core.keyfetch

import java.time.Instant
import scala.concurrent.duration.FiniteDuration

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.RemoteKeyLocation

/** What is known about one location's keys: the last ones fetched, and the last failure if it came after them. */
private[identitychaining] final case class CacheEntry(
    keys: Option[VerificationKeys],
    fetchedAt: Instant,
    failure: Option[String],
    failedAt: Instant
)

/** What recording a fetch leads to.
  *
  * @param answer
  *   for the request that caused the fetch: the keys to use, or why there are none
  */
private[identitychaining] final case class RecordedFetch(
    cache: KeyCache,
    answer: Either[String, VerificationKeys],
    log: Option[KeyFetchLog]
)

/** The keys fetched so far, for the `HttpKeyResolutionService` of each effect library. */
private[identitychaining] final case class KeyCache(
    entries: Map[RemoteKeyLocation, CacheEntry],
    settings: KeyFetchSettings
) {

  /** The answer without fetching, if there is one: keys at most `maxAge` old, or a failure too recent to fetch again.
    */
  def answerWithoutFetching(
      location: RemoteKeyLocation,
      maxAge: FiniteDuration,
      now: Instant
  ): Option[Either[String, VerificationKeys]] =
    entries.get(location).flatMap { c =>
      val young = c.keys.filter(_ => isWithin(maxAge, c.fetchedAt, now))
      young.map(Right(_)).orElse {
        c.failure
          .filter(_ => isWithin(settings.minRefreshInterval, c.failedAt, now))
          .map(staleKeysOr(c, _, now))
      }
    }

  def recordFetch(
      location: RemoteKeyLocation,
      result: Either[String, VerificationKeys],
      now: Instant
  ): RecordedFetch = {
    val before = entries.get(location)
    result match {
      case Right(keys) =>
        val log = Option.when(before.exists(_.failure.isDefined))(KeyFetchLog.recovered(location))
        RecordedFetch(updated(location, CacheEntry(Some(keys), now, None, now)), result, log)
      case Left(e) =>
        val entry  = before.fold(CacheEntry(None, now, Some(e), now))(_.copy(failure = Some(e), failedAt = now))
        val answer = staleKeysOr(entry, e, now)
        val log    = answer match {
          case Right(_) => KeyFetchLog.usingStaleKeys(location, e, entry.fetchedAt)
          case Left(_)  => KeyFetchLog.noKeysLeft(location, e)
        }
        RecordedFetch(updated(location, entry), answer, Some(log))
    }
  }

  private def updated(location: RemoteKeyLocation, entry: CacheEntry): KeyCache =
    copy(entries = entries.updated(location, entry))

  /** The last keys fetched if they are less than `maxStale` old, otherwise the error. */
  private def staleKeysOr(c: CacheEntry, error: String, now: Instant): Either[String, VerificationKeys] =
    c.keys.filter(_ => isWithin(settings.maxStale, c.fetchedAt, now)).toRight(error)

  private def isWithin(period: FiniteDuration, start: Instant, now: Instant): Boolean =
    start.plusMillis(period.toMillis).isAfter(now)
}

private[identitychaining] object KeyCache {
  def empty(settings: KeyFetchSettings): KeyCache = KeyCache(Map.empty, settings)
}
