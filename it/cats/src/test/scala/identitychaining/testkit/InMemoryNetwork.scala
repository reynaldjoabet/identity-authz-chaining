package identitychaining.testkit

import cats.effect.{IO, Ref, Resource}
import com.nimbusds.jose.jwk.JWKSet
import org.http4s.client.Client
import org.http4s.dsl.io.*
import org.http4s.{HttpApp, HttpRoutes, Method, Uri}
import org.typelevel.log4cats.LoggerFactory

import identitychaining.clientauth.service.ClientAuthenticationService
import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.service.{GrantTypeService, MetadataService}
import identitychaining.http.client.HttpKeyResolutionService
import identitychaining.http.server.AuthorizationServerRoutes
import identitychaining.testkit.CatsDomainA.*
import identitychaining.testkit.CatsDomainB.*
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.CatsClients.*
import identitychaining.testkit.TestValues.*

/** Domain A's AS, domain B's AS and B's API (publishing RFC 9728 metadata), each behind its routes, on one in-memory
  * http4s client. B's AS fetches A's keys through A's metadata, over the same client.
  */
object InMemoryNetwork {

  private given CanEqual[Method, Method]     = CanEqual.derived
  private given CanEqual[Uri.Path, Uri.Path] = CanEqual.derived

  val api: HttpsUrl = valid(HttpsUrl.either("https://api.b.example/"))

  private val resourceMetadata =
    s"""{"resource":"$api","authorization_servers":["$bIssuer"],"scopes_supported":["read"]}"""

  def apply()(using LoggerFactory[IO]): IO[Client[IO]] =
    Ref.of[IO, Option[Client[IO]]](None).flatMap { self =>
      val lazyClient = Client[IO](req => Resource.eval(self.get).flatMap(_.fold(sys.error("not ready"))(_.run(req))))
      for {
        aClients <- clientsAt(aIssuer, aTokenEndpoint)
        aEp      <- tokenExchangeService()
        resolver <- HttpKeyResolutionService.make[IO](lazyClient)
        bEp      <- accessTokenService(
          domains = List(trustedA.copy(keys = KeySource.Remote(RemoteKeyLocation.FromMetadata(aIssuer)))),
          keys = resolver
        )
        bClients <- clientsAt(bIssuer, bTokenEndpoint)
        aRoutes   = routes(aIssuer, aTokenEndpoint, aJwksUri, aEp, aClients, new JWKSet(aKey.toPublicJWK))
        bRoutes   = routes(bIssuer, bTokenEndpoint, bJwksUri, bEp, bClients, new JWKSet(bKey.toPublicJWK))
        apiRoutes = HttpRoutes.of[IO] { case GET -> Root / ".well-known" / "oauth-protected-resource" =>
          Ok(resourceMetadata)
        }
        app = HttpApp[IO] { req =>
          val host = req.uri.host.map(_.value)
          val r    =
            if (host.contains("as.a.example")) aRoutes
            else if (host.contains("as.b.example")) bRoutes
            else apiRoutes
          r.orNotFound.run(req)
        }
        client = Client.fromHttpApp(app)
        _ <- self.set(Some(client))
      } yield client
    }

  private def routes(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      jwksUri: HttpsUrl,
      handler: GrantTypeService[IO],
      clients: ClientAuthenticationService[IO],
      keys: JWKSet
  ): HttpRoutes[IO] =
    valid(
      AuthorizationServerRoutes[IO](
        List(handler),
        MetadataService
          .authorizationServerMetadata(issuer, tokenEndpoint, List(handler.grantType), clients.methods, Some(jwksUri)),
        Some(keys)
      )
    )
}
