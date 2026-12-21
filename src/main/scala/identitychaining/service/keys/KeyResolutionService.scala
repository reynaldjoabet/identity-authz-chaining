package identitychaining.service.keys

import cats.Applicative
import cats.effect.std.Mutex
import cats.effect.{Async, Ref, Resource}
import cats.syntax.all.*
import java.time.Instant
import fs2.io.net.Network
import org.http4s.client.Client
import org.typelevel.log4cats.LoggerFactory
import scala.concurrent.duration.*

import identitychaining.http.client.emberClient
import identitychaining.model.*
import identitychaining.model.keys.{KeySource, RemoteKeys}

/** Finds the verification keys a [[identitychaining.model.keys.KeySource]] names. */
trait KeyResolutionService[F[_]] {

  /** The current keys, cached where they are fetched. */
  def keysFor(source: KeySource): F[Either[String, VerificationKeys]]

  /** Fetch again, e.g. because no key matched a JWT's `kid` after a rotation. May return the cached set if it was
    * fetched very recently.
    */
  def refresh(source: KeySource): F[Either[String, VerificationKeys]]
}

object KeyResolutionService {

  /** Supports only [[identitychaining.model.keys.KeySource.Static]], for tests and setups with hand-entered keys. */
  def static[F[_]: Applicative]: KeyResolutionService[F] = new KeyResolutionService[F] {
    def keysFor(source: KeySource): F[Either[String, VerificationKeys]] = source match {
      case KeySource.Static(keys)     => keys.asRight[String].pure[F]
      case KeySource.Remote(location) => s"$location needs an HTTP key resolver".asLeft[VerificationKeys].pure[F]
    }
    def refresh(source: KeySource): F[Either[String, VerificationKeys]] = keysFor(source)
  }

  /** Fetches JWK Set URLs and issuer metadata over HTTPS, with a cache.
    *
    * Only one fetch per location runs at a time: requests that find the keys out of date wait for it and share its
    * result. After a failed fetch, nothing is fetched from that location for `minRefreshInterval`, so a domain that is
    * down is not hit by every token request.
    *
    * Logs to `identitychaining.service.keys.KeyResolutionService`, with the location in the context: a failed fetch
    * (ERROR if no keys are left to use, WARN if recent ones still are), weak keys dropped from a fetched set (WARN),
    * and the first fetch that works again (INFO). It logs once per fetch, so no more often than `minRefreshInterval`.
    *
    * @param ttl
    *   how long fetched keys are used before fetching again
    * @param minRefreshInterval
    *   [[KeyResolutionService.refresh]] does not fetch more often than this, so unknown `kid`s cannot make this AS
    *   hammer the other party. It is also the wait after a failed fetch.
    * @param fetchTimeout
    *   how long one HTTP request may take; fetching through issuer metadata makes two or three
    * @param maxStale
    *   when fetching fails, keys fetched less than this long ago are still used, so a domain that is down for a while
    *   does not stop its users at once
    */
  def http[F[_]: Async: LoggerFactory](
      client: Client[F],
      ttl: NonNegativeDuration = NonNegativeDuration(10, MINUTES),
      minRefreshInterval: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
      maxBodyBytes: ByteLimit = ByteLimit(512 * 1024),
      fetchTimeout: PositiveDuration = PositiveDuration(5, SECONDS),
      maxStale: NonNegativeDuration = NonNegativeDuration(1, HOURS)
  ): F[KeyResolutionService[F]] =
    (Ref.of[F, Map[RemoteKeys, Cached]](Map.empty), Ref.of[F, Map[RemoteKeys, Mutex[F]]](Map.empty)).mapN {
      (cache, locks) =>
        new HttpKeyResolutionService[F](
          LoggerFactory[F].getLoggerFromName(LoggerName),
          client,
          maxBodyBytes,
          fetchTimeout,
          cache,
          locks,
          ttl,
          minRefreshInterval,
          maxStale
        )
    }

  /** [[http]] with an Ember client (see [[identitychaining.http.client.emberClient]]), closed when the resource is
    * released.
    */
  def ember[F[_]: Async: Network: LoggerFactory]: Resource[F, KeyResolutionService[F]] =
    emberClient[F]().evalMap(client => http[F](client))

  private[identitychaining] val LoggerName = "identitychaining.service.keys.KeyResolutionService"

  /** What is known about one location's keys: the last ones fetched, and the last failure if it came after them. */
  private[keys] final case class Cached(
      keys: Option[VerificationKeys],
      fetchedAt: Instant,
      failure: Option[String],
      failedAt: Instant
  )
}
