package identitychaining.client.service

import cats.Monad
import cats.syntax.all.*
import scala.concurrent.duration.*

import identitychaining.client.domain.{ChainingClientError, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.service.{OutgoingHttpService, WellKnownService}

/** Finds ASes from published metadata: which AS protects a resource (RFC 9728), and where an AS's token endpoint is
  * (RFC 8414). Usable on its own, e.g. to fill in a [[identitychaining.client.config.ChainingClientConfig]] at
  * start-up.
  */
final class DiscoveryService[F[_]: Monad](
    http: OutgoingHttpService[F],
    maxBodyBytes: ByteLimit = ByteLimit(256 * 1024),
    timeout: PositiveDuration = PositiveDuration(10, SECONDS)
) {

  /** The ASes a protected resource names in its metadata (RFC 9728 section 3; RFC 10092 section 2.2, first option). The
    * metadata's `resource` MUST be the identifier asked for (RFC 9728 section 3.3).
    */
  def authorizationServers(resource: HttpsUrl): F[Either[ChainingClientError, List[IssuerId]]] =
    DiscoveryRules.resourceMetadataUrl(resource) match {
      case Left(e)    => e.asLeft[List[IssuerId]].pure[F]
      case Right(url) => getJson(url).map(_.flatMap(DiscoveryRules.authorizationServers(resource, _)))
    }

  /** An AS's token endpoint from its RFC 8414 metadata, whose `issuer` MUST be the one asked for (section 3.3). */
  def authorizationServer(issuer: IssuerId): F[Either[ChainingClientError, RemoteAuthorizationServer]] =
    getJson(WellKnownService.authorizationServer(issuer)).map(_.flatMap(DiscoveryRules.authorizationServer(issuer, _)))

  private def getJson(url: HttpsUrl): F[Either[ChainingClientError, Array[Byte]]] =
    http.getJson(url, maxBodyBytes, timeout).map(_.leftMap(ChainingClientError.Transport(_)))
}
