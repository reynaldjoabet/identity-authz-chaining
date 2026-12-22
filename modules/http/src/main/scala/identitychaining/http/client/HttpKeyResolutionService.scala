package identitychaining.http.client

import cats.effect.std.Mutex
import cats.effect.{Async, Clock, Ref, Resource}
import fs2.io.net.Network
import org.typelevel.log4cats.LoggerFactory
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import java.time.Instant
import org.typelevel.log4cats.StructuredLogger
import scala.concurrent.duration.*

import org.http4s.client.Client

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.domain.metadata.IssuerMetadata
import identitychaining.core.service.WellKnownService
import identitychaining.core.service.ports.KeyResolutionService

/** The [[identitychaining.core.service.ports.KeyResolutionService]] adapter that fetches JWK Set URLs and issuer
  * metadata over HTTPS. Build it with [[HttpKeyResolutionService.make]] or [[HttpKeyResolutionService.ember]].
  */
final class HttpKeyResolutionService[F[_]: Async] private (
    logger: StructuredLogger[F],
    client: Client[F],
    maxBodyBytes: Int,
    fetchTimeout: FiniteDuration,
    cache: Ref[F, Map[RemoteKeyLocation, HttpKeyResolutionService.CacheEntry]],
    locks: Ref[F, Map[RemoteKeyLocation, Mutex[F]]],
    ttl: FiniteDuration,
    minRefreshInterval: FiniteDuration,
    maxStale: FiniteDuration
) extends KeyResolutionService[F] {
  import HttpKeyResolutionService.*

  def keysFor(source: KeySource): F[Either[String, VerificationKeys]] =
    source match {
      case KeySource.Static(keys)     => keys.asRight[String].pure[F]
      case KeySource.Remote(location) => keysNoOlderThan(location, ttl)
    }

  def refresh(source: KeySource): F[Either[String, VerificationKeys]] =
    source match {
      case KeySource.Static(keys)     => keys.asRight[String].pure[F]
      case KeySource.Remote(location) => keysNoOlderThan(location, minRefreshInterval)
    }

  /** Keys at most `maxAge` old, fetching them if needed. The cache is checked again under the lock, because another
    * request may have fetched while this one waited.
    */
  private def keysNoOlderThan(
      location: RemoteKeyLocation,
      maxAge: FiniteDuration
  ): F[Either[String, VerificationKeys]] =
    answerWithoutFetching(location, maxAge).flatMap {
      case Some(result) => result.pure[F]
      case None         =>
        lockFor(location).flatMap {
          _.lock.surround {
            answerWithoutFetching(location, maxAge).flatMap {
              case Some(result) => result.pure[F]
              case None         =>
                Clock[F].realTimeInstant.flatMap(now => fetch(location).flatMap(recordFetch(location, now, _)))
            }
          }
        }
    }

  /** The answer without fetching, if there is one: keys young enough, or a failure too recent to fetch again. */
  private def answerWithoutFetching(
      location: RemoteKeyLocation,
      maxAge: FiniteDuration
  ): F[Option[Either[String, VerificationKeys]]] =
    (Clock[F].realTimeInstant, cache.get.map(_.get(location))).mapN { (now, entry) =>
      entry.flatMap { c =>
        val young = c.keys.filter(_ => c.fetchedAt.plusMillis(maxAge.toMillis).isAfter(now))
        young.map(_.asRight[String]).orElse {
          c.failure
            .filter(_ => c.failedAt.plusMillis(minRefreshInterval.toMillis).isAfter(now))
            .map(staleKeysOr(c, _, now))
        }
      }
    }

  private def recordFetch(
      location: RemoteKeyLocation,
      now: Instant,
      result: Either[String, VerificationKeys]
  ): F[Either[String, VerificationKeys]] =
    cache
      .modify { all =>
        val before = all.get(location)
        result match {
          case Right(keys) =>
            val log =
              if (before.exists(_.failure.isDefined))
                logger.info(context(location))(s"Fetched the keys from $location again after a failure")
              else Async[F].unit
            (all.updated(location, CacheEntry(Some(keys), now, None, now)), (result, log))
          case Left(e) =>
            val entry  = before.fold(CacheEntry(None, now, Some(e), now))(_.copy(failure = Some(e), failedAt = now))
            val answer = staleKeysOr(entry, e, now)
            val log    = answer match {
              case Right(_) =>
                logger.warn(context(location))(
                  s"Fetching the keys from $location failed; still using the keys fetched at ${entry.fetchedAt}. $e"
                )
              case Left(_) =>
                logger.error(context(location))(
                  s"Fetching the keys from $location failed, and no earlier keys are usable: requests that need them " +
                    s"fail with temporarily_unavailable until a fetch works. $e"
                )
            }
            (all.updated(location, entry), (answer, log))
        }
      }
      .flatMap { case (answer, log) => log.as(answer) }

  private def context(location: RemoteKeyLocation): Map[String, String] =
    location match {
      case RemoteKeyLocation.JwksUrl(url)         => Map("jwks_uri" -> url)
      case RemoteKeyLocation.FromMetadata(issuer) => Map("issuer" -> issuer)
    }

  /** The last keys fetched if they are less than `maxStale` old, otherwise the error. */
  private def staleKeysOr(c: CacheEntry, error: String, now: Instant): Either[String, VerificationKeys] =
    c.keys.filter(_ => c.fetchedAt.plusMillis(maxStale.toMillis).isAfter(now)).toRight(error)

  private def lockFor(location: RemoteKeyLocation): F[Mutex[F]] =
    Mutex[F].flatMap { fresh =>
      locks.modify(all => all.get(location).fold((all.updated(location, fresh), fresh))(m => (all, m)))
    }

  private def fetch(location: RemoteKeyLocation): F[Either[String, VerificationKeys]] =
    location match {
      case RemoteKeyLocation.JwksUrl(url)         => fetchJwks(location, url)
      case RemoteKeyLocation.FromMetadata(issuer) =>
        client
          .getJson(WellKnownService.authorizationServer(issuer), maxBodyBytes, fetchTimeout)
          .flatMap {
            case Right(body) => body.asRight[String].pure[F]
            case Left(_)     => client.getJson(WellKnownService.openIdConfiguration(issuer), maxBodyBytes, fetchTimeout)
          }
          .flatMap {
            case Left(e)     => e.asLeft[VerificationKeys].pure[F]
            case Right(body) =>
              jwksUriFromMetadata(issuer, body) match {
                case Left(e)    => e.asLeft[VerificationKeys].pure[F]
                case Right(url) => fetchJwks(location, url)
              }
          }
    }

  /** The metadata `issuer` MUST be identical to the expected issuer id (RFC 8414 section 3.3). */
  private def jwksUriFromMetadata(issuer: IssuerId, body: Array[Byte]): Either[String, HttpsUrl] =
    for {
      metadata <- IssuerMetadata.parse(body).leftMap(e => s"issuer metadata does not parse: $e")
      _        <- Either.cond(metadata.issuer == issuer, (), s"metadata issuer ${metadata.issuer} differs from $issuer")
      raw      <- metadata.jwksUri.toRight("issuer metadata has no jwks_uri")
      url      <- HttpsUrl.either(raw).leftMap(e => s"jwks_uri $raw: $e")
    } yield url

  private def fetchJwks(location: RemoteKeyLocation, url: HttpsUrl): F[Either[String, VerificationKeys]] =
    client.getJson(url, maxBodyBytes, fetchTimeout).flatMap {
      case Left(e)     => e.asLeft[VerificationKeys].pure[F]
      case Right(body) =>
        Either.catchNonFatal(JWKSet.parse(String(body, "UTF-8"))) match {
          case Left(e)    => s"JWK Set at $url does not parse: ${e.getMessage}".asLeft[VerificationKeys].pure[F]
          case Right(set) =>
            VerificationKeys.dropWeak(set) match {
              case Left(e)     => s"JWK Set at $url: $e".asLeft[VerificationKeys].pure[F]
              case Right(keys) =>
                val dropped = set.getKeys.size - keys.getKeys.size
                val warn    =
                  if (dropped == 0) Async[F].unit
                  else
                    logger.warn(context(location))(
                      s"Ignored $dropped RSA key(s) under ${VerificationKeys.MinRsaBits} bits in the JWK Set at $url"
                    )
                warn.as(keys.asRight[String])
            }
        }
    }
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
    *   [[identitychaining.core.service.ports.KeyResolutionService.refresh]] does not fetch more often than this, so
    *   unknown `kid`s cannot make this AS hammer the other party. It is also the wait after a failed fetch.
    * @param fetchTimeout
    *   how long one HTTP request may take; fetching through issuer metadata makes two or three
    * @param maxStale
    *   when fetching fails, keys fetched less than this long ago are still used, so a domain that is down for a while
    *   does not stop its users at once
    */
  def make[F[_]: {Async, LoggerFactory}](
      client: Client[F],
      ttl: NonNegativeDuration = NonNegativeDuration(10, MINUTES),
      minRefreshInterval: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
      maxBodyBytes: ByteLimit = ByteLimit(512 * 1024),
      fetchTimeout: PositiveDuration = PositiveDuration(5, SECONDS),
      maxStale: NonNegativeDuration = NonNegativeDuration(1, HOURS)
  ): F[KeyResolutionService[F]] =
    (Ref.of[F, Map[RemoteKeyLocation, CacheEntry]](Map.empty), Ref.of[F, Map[RemoteKeyLocation, Mutex[F]]](Map.empty))
      .mapN { (cache, locks) =>
        HttpKeyResolutionService[F](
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

  /** [[make]] with an Ember client (see [[identitychaining.http.client.emberClient]]), closed when the resource is
    * released.
    */
  def ember[F[_]: {Async, Network, LoggerFactory}]: Resource[F, KeyResolutionService[F]] =
    emberClient[F]().evalMap(client => make[F](client))

  private[client] val LoggerName = "identitychaining.http.client.HttpKeyResolutionService"

  /** What is known about one location's keys: the last ones fetched, and the last failure if it came after them. */
  private[client] final case class CacheEntry(
      keys: Option[VerificationKeys],
      fetchedAt: Instant,
      failure: Option[String],
      failedAt: Instant
  )
}
