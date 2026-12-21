package identitychaining.service.keys

import cats.effect.std.Mutex
import cats.effect.{Async, Clock, Ref}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import java.time.Instant
import org.typelevel.log4cats.StructuredLogger
import scala.concurrent.duration.*

import org.http4s.client.Client

import identitychaining.http.client.getJson
import identitychaining.model.*
import identitychaining.model.keys.{KeySource, RemoteKeys}
import identitychaining.model.metadata.IssuerMetadata
import identitychaining.service.metadata.WellKnownService

private final class HttpKeyResolutionService[F[_]: Async](
    logger: StructuredLogger[F],
    client: Client[F],
    maxBodyBytes: Int,
    fetchTimeout: FiniteDuration,
    cache: Ref[F, Map[RemoteKeys, KeyResolutionService.Cached]],
    locks: Ref[F, Map[RemoteKeys, Mutex[F]]],
    ttl: FiniteDuration,
    minRefreshInterval: FiniteDuration,
    maxStale: FiniteDuration
) extends KeyResolutionService[F] {
  import KeyResolutionService.*

  def keysFor(source: KeySource): F[Either[String, VerificationKeys]] =
    source match {
      case KeySource.Static(keys)     => keys.asRight[String].pure[F]
      case KeySource.Remote(location) => cached(location, ttl)
    }

  def refresh(source: KeySource): F[Either[String, VerificationKeys]] =
    source match {
      case KeySource.Static(keys)     => keys.asRight[String].pure[F]
      case KeySource.Remote(location) => cached(location, minRefreshInterval)
    }

  /** Keys at most `maxAge` old, fetching them if needed. The cache is checked again under the lock, because another
    * request may have fetched while this one waited.
    */
  private def cached(location: RemoteKeys, maxAge: FiniteDuration): F[Either[String, VerificationKeys]] =
    answer(location, maxAge).flatMap {
      case Some(result) => result.pure[F]
      case None         =>
        lockFor(location).flatMap {
          _.lock.surround {
            answer(location, maxAge).flatMap {
              case Some(result) => result.pure[F]
              case None => Clock[F].realTimeInstant.flatMap(now => fetch(location).flatMap(record(location, now, _)))
            }
          }
        }
    }

  /** The answer without fetching, if there is one: keys young enough, or a failure too recent to fetch again. */
  private def answer(location: RemoteKeys, maxAge: FiniteDuration): F[Option[Either[String, VerificationKeys]]] =
    (Clock[F].realTimeInstant, cache.get.map(_.get(location))).mapN { (now, entry) =>
      entry.flatMap { c =>
        val young = c.keys.filter(_ => c.fetchedAt.plusMillis(maxAge.toMillis).isAfter(now))
        young.map(_.asRight[String]).orElse {
          c.failure.filter(_ => c.failedAt.plusMillis(minRefreshInterval.toMillis).isAfter(now)).map(staleOr(c, _, now))
        }
      }
    }

  private def record(
      location: RemoteKeys,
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
            (all.updated(location, Cached(Some(keys), now, None, now)), (result, log))
          case Left(e) =>
            val entry  = before.fold(Cached(None, now, Some(e), now))(_.copy(failure = Some(e), failedAt = now))
            val answer = staleOr(entry, e, now)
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

  private def context(location: RemoteKeys): Map[String, String] =
    location match {
      case RemoteKeys.JwksUrl(url)         => Map("jwks_uri" -> url)
      case RemoteKeys.FromMetadata(issuer) => Map("issuer" -> issuer)
    }

  /** The last keys fetched if they are less than `maxStale` old, otherwise the error. */
  private def staleOr(c: Cached, error: String, now: Instant): Either[String, VerificationKeys] =
    c.keys.filter(_ => c.fetchedAt.plusMillis(maxStale.toMillis).isAfter(now)).toRight(error)

  private def lockFor(location: RemoteKeys): F[Mutex[F]] =
    Mutex[F].flatMap { fresh =>
      locks.modify(all => all.get(location).fold((all.updated(location, fresh), fresh))(m => (all, m)))
    }

  private def fetch(location: RemoteKeys): F[Either[String, VerificationKeys]] =
    location match {
      case RemoteKeys.JwksUrl(url)         => fetchJwks(location, url)
      case RemoteKeys.FromMetadata(issuer) =>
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

  private def fetchJwks(location: RemoteKeys, url: HttpsUrl): F[Either[String, VerificationKeys]] =
    client.getJson(url, maxBodyBytes, fetchTimeout).flatMap {
      case Left(e)     => e.asLeft[VerificationKeys].pure[F]
      case Right(body) =>
        Either.catchNonFatal(JWKSet.parse(new String(body, "UTF-8"))) match {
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
