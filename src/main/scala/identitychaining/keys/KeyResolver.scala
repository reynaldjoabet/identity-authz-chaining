package identitychaining.keys

import cats.Applicative
import cats.effect.std.Mutex
import cats.effect.{Async, Clock, Ref}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import java.net.URI
import java.time.Instant
import org.http4s.client.Client
import org.typelevel.log4cats.{LoggerFactory, StructuredLogger}
import scala.concurrent.duration.*

import identitychaining.http.HttpFetch
import identitychaining.model.*

/** Finds the verification keys a [[KeySource]] names. */
trait KeyResolver[F[_]] {

  /** The current keys, cached where they are fetched. */
  def keysFor(source: KeySource): F[Either[String, VerificationKeys]]

  /** Fetch again, e.g. because no key matched a JWT's `kid` after a rotation. May return the cached set if it was
    * fetched very recently.
    */
  def refresh(source: KeySource): F[Either[String, VerificationKeys]]
}

object KeyResolver {

  /** Supports only [[KeySource.Static]], for tests and setups with hand-entered keys. */
  def static[F[_]: Applicative]: KeyResolver[F] = new KeyResolver[F] {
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
    * Logs to `identitychaining.keys.KeyResolver`, with the location in the context: a failed fetch (ERROR if no keys
    * are left to use, WARN if recent ones still are), weak keys dropped from a fetched set (WARN), and the first fetch
    * that works again (INFO). It logs once per fetch, so no more often than `minRefreshInterval`.
    *
    * @param ttl
    *   how long fetched keys are used before fetching again
    * @param minRefreshInterval
    *   [[KeyResolver.refresh]] does not fetch more often than this, so unknown `kid`s cannot make this AS hammer the
    *   other party. It is also the wait after a failed fetch.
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
  ): F[KeyResolver[F]] =
    (Ref.of[F, Map[RemoteKeys, Cached]](Map.empty), Ref.of[F, Map[RemoteKeys, Mutex[F]]](Map.empty)).mapN {
      (cache, locks) =>
        new HttpKeyResolver[F](
          LoggerFactory[F].getLoggerFromName(LoggerName),
          new HttpFetch[F](client, maxBodyBytes, fetchTimeout),
          cache,
          locks,
          ttl,
          minRefreshInterval,
          maxStale
        )
    }

  private[identitychaining] val LoggerName = "identitychaining.keys.KeyResolver"

  /** What is known about one location's keys: the last ones fetched, and the last failure if it came after them. */
  private[keys] final case class Cached(
      keys: Option[VerificationKeys],
      fetchedAt: Instant,
      failure: Option[String],
      failedAt: Instant
  )

  /** RFC 8414 section 3: the well-known segment goes between the host and the issuer's path. */
  private[identitychaining] def rfc8414MetadataUrl(issuer: IssuerId): HttpsUrl =
    wellKnown(issuer, "oauth-authorization-server")

  /** OpenID Connect Discovery: the well-known segment is appended to the issuer. */
  private[identitychaining] def oidcMetadataUrl(issuer: IssuerId): HttpsUrl =
    HttpsUrl.assume(issuer.stripSuffix("/") + "/.well-known/openid-configuration")

  /** RFC 8414 section 3 and RFC 9728 section 3: `/.well-known/<suffix>`, then the path of the identifier, if any. */
  private[identitychaining] def wellKnown(identifier: IssuerId, suffix: String): HttpsUrl = {
    val uri  = new URI(identifier)
    val path = Option(uri.getRawPath).filterNot(p => p.isEmpty || p == "/").getOrElse("")
    // An IssuerId is an https URL without query or fragment, so adding to its path keeps it an HttpsUrl.
    HttpsUrl.assume(s"https://${uri.getRawAuthority}/.well-known/$suffix$path")
  }
}

private final class HttpKeyResolver[F[_]: Async](
    logger: StructuredLogger[F],
    fetcher: HttpFetch[F],
    cache: Ref[F, Map[RemoteKeys, KeyResolver.Cached]],
    locks: Ref[F, Map[RemoteKeys, Mutex[F]]],
    ttl: FiniteDuration,
    minRefreshInterval: FiniteDuration,
    maxStale: FiniteDuration
) extends KeyResolver[F] {
  import KeyResolver.*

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
        fetcher
          .get(rfc8414MetadataUrl(issuer))
          .flatMap {
            case Right(body) => body.asRight[String].pure[F]
            case Left(_)     => fetcher.get(oidcMetadataUrl(issuer))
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
    fetcher.get(url).flatMap {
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
