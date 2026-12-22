package identitychaining.http.client

import cats.data.EitherT
import cats.effect.std.Mutex
import cats.effect.{Async, Clock, Ref, Resource}
import cats.syntax.all.*
import fs2.io.net.Network
import org.http4s.client.Client
import org.typelevel.log4cats.{LoggerFactory, StructuredLogger}
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.http.OutgoingAddresses
import identitychaining.core.keyfetch.{KeyCache, KeyDocuments, KeyFetchLog, KeyFetchSettings}
import identitychaining.core.service.{KeyResolutionService, WellKnownService}

/** The [[identitychaining.core.service.KeyResolutionService]] adapter that fetches JWK Set URLs and issuer metadata
  * over HTTPS. Build it with [[HttpKeyResolutionService.make]] or [[HttpKeyResolutionService.ember]].
  */
final class HttpKeyResolutionService[F[_]: Async] private (
    logger: StructuredLogger[F],
    client: Client[F],
    cache: Ref[F, KeyCache],
    locks: Ref[F, Map[RemoteKeyLocation, Mutex[F]]],
    settings: KeyFetchSettings
) extends KeyResolutionService[F] {

  private type Result[A] = EitherT[F, String, A]

  def keysFor(source: KeySource): F[Either[String, VerificationKeys]] = keysNoOlderThan(source, settings.ttl)

  def refresh(source: KeySource): F[Either[String, VerificationKeys]] =
    keysNoOlderThan(source, settings.minRefreshInterval)

  /** Keys at most `maxAge` old, fetching them if needed. The cache is checked again under the lock, because another
    * request may have fetched while this one waited.
    */
  private def keysNoOlderThan(source: KeySource, maxAge: FiniteDuration): F[Either[String, VerificationKeys]] =
    source match {
      case KeySource.Static(keys)     => keys.asRight[String].pure[F]
      case KeySource.Remote(location) =>
        def cachedOr(otherwise: F[Either[String, VerificationKeys]]): F[Either[String, VerificationKeys]] =
          (Clock[F].realTimeInstant, cache.get)
            .mapN((now, known) => known.answerWithoutFetching(location, maxAge, now))
            .flatMap(_.fold(otherwise)(_.pure[F]))

        cachedOr(lockFor(location).flatMap(_.lock.surround(cachedOr(fetchAndRecord(location)))))
    }

  private def fetchAndRecord(location: RemoteKeyLocation): F[Either[String, VerificationKeys]] =
    for {
      now    <- Clock[F].realTimeInstant
      result <- fetch(location).value
      done   <- cache.modify { known =>
        val recorded = known.recordFetch(location, result, now)
        (recorded.cache, recorded)
      }
      _ <- done.log.traverse_(write)
    } yield done.answer

  private def write(line: KeyFetchLog): F[Unit] = line.level match {
    case KeyFetchLog.Level.Info  => logger.info(line.context)(line.message)
    case KeyFetchLog.Level.Warn  => logger.warn(line.context)(line.message)
    case KeyFetchLog.Level.Error => logger.error(line.context)(line.message)
  }

  private def lockFor(location: RemoteKeyLocation): F[Mutex[F]] =
    Mutex[F].flatMap { fresh =>
      locks.modify(all => all.get(location).fold((all.updated(location, fresh), fresh))(m => (all, m)))
    }

  private def fetch(location: RemoteKeyLocation): Result[VerificationKeys] =
    location match {
      case RemoteKeyLocation.JwksUrl(url)         => fetchJwks(location, url)
      case RemoteKeyLocation.FromMetadata(issuer) =>
        for {
          body <- getJson(WellKnownService.authorizationServer(issuer))
            .orElse(getJson(WellKnownService.openIdConfiguration(issuer)))
          url  <- EitherT.fromEither[F](KeyDocuments.jwksUriFromMetadata(issuer, body))
          keys <- fetchJwks(location, url)
        } yield keys
    }

  private def fetchJwks(location: RemoteKeyLocation, url: HttpsUrl): Result[VerificationKeys] =
    for {
      body   <- getJson(url)
      parsed <- EitherT.fromEither[F](KeyDocuments.parseJwks(url, body))
      _      <- EitherT.liftF(write(KeyFetchLog.weakKeysIgnored(location, url, parsed.weak)).whenA(parsed.weak > 0))
    } yield parsed.keys

  private def getJson(url: HttpsUrl): Result[Array[Byte]] =
    EitherT(client.getJson(url, settings.maxBodyBytes, settings.fetchTimeout))
}

object HttpKeyResolutionService {

  /** Fetches JWK Set URLs and issuer metadata over HTTPS, with a cache.
    *
    * Only one fetch per location runs at a time: requests that find the keys out of date wait for it and share its
    * result. After a failed fetch, nothing is fetched from that location for `minRefreshInterval`, so a domain that is
    * down is not hit by every token request.
    *
    * Logs to `identitychaining.http.client.HttpKeyResolutionService`, with the location in the context: a failed fetch
    * (ERROR if no keys are left to use, WARN if recent ones still are), weak keys dropped from a fetched set (WARN),
    * and the first fetch that works again (INFO). It logs once per fetch, so no more often than `minRefreshInterval`.
    *
    * @param ttl
    *   how long fetched keys are used before fetching again
    * @param minRefreshInterval
    *   [[identitychaining.core.service.KeyResolutionService.refresh]] does not fetch more often than this, so unknown
    *   `kid`s cannot make this AS hammer the other party. It is also the wait after a failed fetch.
    * @param fetchTimeout
    *   how long one HTTP request may take; fetching through issuer metadata makes two or three
    * @param maxStale
    *   when fetching fails, keys fetched less than this long ago are still used, so a domain that is down for a while
    *   does not stop its users at once
    */
  def make[F[_]: {Async, LoggerFactory}](
      client: Client[F],
      ttl: PositiveDuration = KeyFetchSettings.Default.ttl,
      minRefreshInterval: PositiveDuration = KeyFetchSettings.Default.minRefreshInterval,
      maxBodyBytes: ByteLimit = KeyFetchSettings.Default.maxBodyBytes,
      fetchTimeout: PositiveDuration = KeyFetchSettings.Default.fetchTimeout,
      maxStale: PositiveDuration = KeyFetchSettings.Default.maxStale
  ): F[KeyResolutionService[F]] = {
    val settings = KeyFetchSettings(ttl, minRefreshInterval, maxBodyBytes, fetchTimeout, maxStale)
    (Ref.of[F, KeyCache](KeyCache.empty(settings)), Ref.of[F, Map[RemoteKeyLocation, Mutex[F]]](Map.empty)).mapN {
      (cache, locks) =>
        HttpKeyResolutionService[F](LoggerFactory[F].getLoggerFromName(LoggerName), client, cache, locks, settings)
    }
  }

  /** [[make]] with an Ember client (see [[identitychaining.http.client.emberClient]]), closed when the resource is
    * released.
    *
    * @param addresses
    *   which addresses keys may be fetched from. The other party's metadata chooses its `jwks_uri`, so this keeps it
    *   from pointing the fetch at this server's own network.
    */
  def ember[F[_]: {Async, Network, LoggerFactory}](
      addresses: OutgoingAddresses = OutgoingAddresses.PublicOnly
  ): Resource[F, KeyResolutionService[F]] =
    emberClient[F](addresses = addresses).evalMap(client => make[F](client))

  private[client] val LoggerName = "identitychaining.http.client.HttpKeyResolutionService"
}
