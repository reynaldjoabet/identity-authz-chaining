package identitychaining.client

import cats.effect.{Async, Resource}
import cats.syntax.all.*
import fs2.io.net.Network
import org.http4s.client.Client
import scala.concurrent.duration.*

import identitychaining.http.{EmberClients, HttpFetch}
import identitychaining.metadata.WellKnown
import identitychaining.model.*

/** Finds ASes from published metadata: which AS protects a resource (RFC 9728), and where an AS's token endpoint is
  * (RFC 8414). Usable on its own, e.g. to fill in a [[ChainingClientConfig]] at start-up.
  */
final class Discovery[F[_]: Async](
    client: Client[F],
    maxBodyBytes: ByteLimit = ByteLimit(256 * 1024),
    timeout: PositiveDuration = PositiveDuration(10, SECONDS)
) {
  import ChainingClientError.*

  private val http = new HttpFetch[F](client, maxBodyBytes, timeout)

  /** The ASes a protected resource names in its metadata (RFC 9728 section 3; RFC 10092 section 2.2, first option). The
    * metadata's `resource` MUST be the identifier asked for (RFC 9728 section 3.3).
    */
  def authorizationServers(resource: HttpsUrl): F[Either[ChainingClientError, List[IssuerId]]] =
    WellKnown.protectedResource(resource) match {
      case Left(e)    => InvalidResponse(e).asLeft[List[IssuerId]].pure[F]
      case Right(url) =>
        http.get(url).map {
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
    http.get(WellKnown.authorizationServer(issuer)).map {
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

object Discovery {

  /** On an [[identitychaining.http.EmberClients.default]] HTTP client, closed when the resource is released. */
  def ember[F[_]: Async: Network]: Resource[F, Discovery[F]] =
    EmberClients.default[F]().map(client => new Discovery[F](client))
}
