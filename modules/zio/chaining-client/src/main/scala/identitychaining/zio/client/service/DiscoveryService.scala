package identitychaining.zio.client.service

import scala.concurrent.duration.SECONDS
import zio.{IO, ZIO}

import identitychaining.client.domain.{ChainingClientError, RemoteAuthorizationServer}
import identitychaining.client.service.DiscoveryRules
import identitychaining.core.domain.*
import identitychaining.core.service.WellKnownService
import identitychaining.zio.core.service.OutgoingHttpService

/** Finds ASes from published metadata: which AS protects a resource (RFC 9728), and where an AS's token endpoint is
  * (RFC 8414). Usable on its own, e.g. to fill in a [[identitychaining.client.config.ChainingClientConfig]] at
  * start-up.
  */
final class DiscoveryService(
    http: OutgoingHttpService,
    maxBodyBytes: ByteLimit = ByteLimit(256 * 1024),
    timeout: PositiveDuration = PositiveDuration(10, SECONDS)
) {

  /** The ASes a protected resource names in its metadata (RFC 9728 section 3; RFC 10092 section 2.2, first option). The
    * metadata's `resource` MUST be the identifier asked for (RFC 9728 section 3.3).
    */
  def authorizationServers(resource: HttpsUrl): IO[ChainingClientError, List[IssuerId]] =
    for {
      url     <- ZIO.fromEither(DiscoveryRules.resourceMetadataUrl(resource))
      body    <- getJson(url)
      servers <- ZIO.fromEither(DiscoveryRules.authorizationServers(resource, body))
    } yield servers

  /** An AS's token endpoint from its RFC 8414 metadata, whose `issuer` MUST be the one asked for (section 3.3). */
  def authorizationServer(issuer: IssuerId): IO[ChainingClientError, RemoteAuthorizationServer] =
    getJson(WellKnownService.authorizationServer(issuer))
      .flatMap(body => ZIO.fromEither(DiscoveryRules.authorizationServer(issuer, body)))

  private def getJson(url: HttpsUrl): IO[ChainingClientError, Array[Byte]] =
    http.getJson(url, maxBodyBytes, timeout).mapError(ChainingClientError.Transport(_))
}
