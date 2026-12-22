package identitychaining.zio.http.client

import scala.concurrent.duration.FiniteDuration
import zio.{Clock, IO, LogAnnotation, Ref, Semaphore, UIO, URIO, URLayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.keyfetch.{KeyCache, KeyDocuments, KeyFetchLog, KeyFetchSettings}
import identitychaining.core.service.WellKnownService
import identitychaining.zio.core.service.{KeyResolutionService, OutgoingHttpService}

/** The [[identitychaining.zio.core.service.KeyResolutionService]] adapter that fetches JWK Set URLs and issuer metadata
  * over HTTPS. Build it with [[HttpKeyResolutionService.make]] or [[HttpKeyResolutionService.layer]].
  */
final class HttpKeyResolutionService private (
    http: OutgoingHttpService,
    cache: Ref[KeyCache],
    locks: Ref[Map[RemoteKeyLocation, Semaphore]],
    settings: KeyFetchSettings
) extends KeyResolutionService {

  def keysFor(source: KeySource): IO[String, VerificationKeys] = keysNoOlderThan(source, settings.ttl)

  def refresh(source: KeySource): IO[String, VerificationKeys] = keysNoOlderThan(source, settings.minRefreshInterval)

  /** Keys at most `maxAge` old, fetching them if needed. The cache is checked again under the lock, because another
    * request may have fetched while this one waited.
    */
  private def keysNoOlderThan(source: KeySource, maxAge: FiniteDuration): IO[String, VerificationKeys] =
    source match {
      case KeySource.Static(keys)     => ZIO.succeed(keys)
      case KeySource.Remote(location) =>
        def cachedOr(otherwise: IO[String, VerificationKeys]): IO[String, VerificationKeys] =
          Clock.instant.zip(cache.get).flatMap { (now, known) =>
            known.answerWithoutFetching(location, maxAge, now).fold(otherwise)(ZIO.fromEither(_))
          }

        cachedOr(lockFor(location).flatMap(_.withPermit(cachedOr(fetchAndRecord(location)))))
    }

  private def fetchAndRecord(location: RemoteKeyLocation): IO[String, VerificationKeys] =
    for {
      now    <- Clock.instant
      result <- fetch(location).either
      done   <- cache.modify { known =>
        val recorded = known.recordFetch(location, result, now)
        (recorded, recorded.cache)
      }
      _    <- ZIO.foreachDiscard(done.log)(write)
      keys <- ZIO.fromEither(done.answer)
    } yield keys

  private def write(line: KeyFetchLog): UIO[Unit] =
    ZIO.logAnnotate(line.context.map(LogAnnotation(_, _)).toSet) {
      line.level match {
        case KeyFetchLog.Level.Info  => ZIO.logInfo(line.message)
        case KeyFetchLog.Level.Warn  => ZIO.logWarning(line.message)
        case KeyFetchLog.Level.Error => ZIO.logError(line.message)
      }
    }

  private def lockFor(location: RemoteKeyLocation): UIO[Semaphore] =
    Semaphore.make(1).flatMap { fresh =>
      locks.modify(all => all.get(location).fold((fresh, all.updated(location, fresh)))(s => (s, all)))
    }

  private def fetch(location: RemoteKeyLocation): IO[String, VerificationKeys] =
    location match {
      case RemoteKeyLocation.JwksUrl(url)         => fetchJwks(location, url)
      case RemoteKeyLocation.FromMetadata(issuer) =>
        for {
          body <- getJson(WellKnownService.authorizationServer(issuer))
            .orElse(getJson(WellKnownService.openIdConfiguration(issuer)))
          url  <- ZIO.fromEither(KeyDocuments.jwksUriFromMetadata(issuer, body))
          keys <- fetchJwks(location, url)
        } yield keys
    }

  private def fetchJwks(location: RemoteKeyLocation, url: HttpsUrl): IO[String, VerificationKeys] =
    for {
      body   <- getJson(url)
      parsed <- ZIO.fromEither(KeyDocuments.parseJwks(url, body))
      _      <- write(KeyFetchLog.weakKeysIgnored(location, url, parsed.weak)).when(parsed.weak > 0)
    } yield parsed.keys

  private def getJson(url: HttpsUrl): IO[String, Array[Byte]] =
    http.getJson(url, settings.maxBodyBytes, settings.fetchTimeout)
}

object HttpKeyResolutionService {

  /** Fetches JWK Set URLs and issuer metadata over HTTPS, with a cache.
    *
    * Only one fetch per location runs at a time: requests that find the keys out of date wait for it and share its
    * result. After a failed fetch, nothing is fetched from that location for `minRefreshInterval`, so a domain that is
    * down is not hit by every token request.
    *
    * Logs with the location (`jwks_uri` or `issuer`) as an annotation: a failed fetch (ERROR if no keys are left to
    * use, WARN if recent ones still are), weak keys dropped from a fetched set (WARN), and the first fetch that works
    * again (INFO). It logs once per fetch, so no more often than `minRefreshInterval`.
    */
  def make(settings: KeyFetchSettings = KeyFetchSettings.Default): URIO[OutgoingHttpService, KeyResolutionService] =
    for {
      http  <- ZIO.service[OutgoingHttpService]
      cache <- Ref.make(KeyCache.empty(settings))
      locks <- Ref.make(Map.empty[RemoteKeyLocation, Semaphore])
    } yield HttpKeyResolutionService(http, cache, locks, settings)

  /** [[make]] as a layer. */
  def layer(
      settings: KeyFetchSettings = KeyFetchSettings.Default
  ): URLayer[OutgoingHttpService, KeyResolutionService] = ZLayer(make(settings))
}
