package identitychaining.client.service

import cats.Monad
import cats.syntax.all.*
import scala.concurrent.duration.*

import identitychaining.client.domain.{ChainingClientError, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.{IssuerMetadata, ProtectedResourceMetadata}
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
  import ChainingClientError.*

  /** The ASes a protected resource names in its metadata (RFC 9728 section 3; RFC 10092 section 2.2, first option). The
    * metadata's `resource` MUST be the identifier asked for (RFC 9728 section 3.3).
    */
  def authorizationServers(resource: HttpsUrl): F[Either[ChainingClientError, List[IssuerId]]] =
    WellKnownService.protectedResource(resource) match {
      case Left(e)    => InvalidResponse(e).asLeft[List[IssuerId]].pure[F]
      case Right(url) =>
        http.getJson(url, maxBodyBytes, timeout).map {
          _.leftMap(Transport(_)).flatMap { body =>
            for {
              md      <- ProtectedResourceMetadata.parse(body).leftMap(e => InvalidResponse(s"resource metadata: $e"))
              _       <- Either.cond(md.resource == resource, (), InvalidResponse(s"metadata is for ${md.resource}"))
              servers <- md.authorizationServers
                .getOrElse(Nil)
                .traverse(s => IssuerId.either(s).leftMap(e => InvalidResponse(s"authorization server $s: $e")))
            } yield servers
          }
        }
    }

  /** An AS's token endpoint from its RFC 8414 metadata, whose `issuer` MUST be the one asked for (section 3.3). */
  def authorizationServer(issuer: IssuerId): F[Either[ChainingClientError, RemoteAuthorizationServer]] =
    http.getJson(WellKnownService.authorizationServer(issuer), maxBodyBytes, timeout).map {
      _.leftMap(Transport(_)).flatMap { body =>
        for {
          md  <- IssuerMetadata.parse(body).leftMap(e => InvalidResponse(s"issuer metadata: $e"))
          _   <- Either.cond(md.issuer == issuer, (), InvalidResponse(s"metadata issuer ${md.issuer} is not $issuer"))
          raw <- md.tokenEndpoint.toRight(InvalidResponse("metadata has no token_endpoint"))
          te  <- HttpsUrl.either(raw).leftMap(e => InvalidResponse(s"token_endpoint $raw: $e"))
        } yield RemoteAuthorizationServer(issuer, te)
      }
    }
}
