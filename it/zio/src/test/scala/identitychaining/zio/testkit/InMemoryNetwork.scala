package identitychaining.zio.testkit

import com.nimbusds.jose.jwk.JWKSet
import zio.http.{Client, Handler, Method, Response, Routes}
import zio.{Promise, UIO, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.service.MetadataService
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.TestValues.*
import identitychaining.zio.clientauth.service.ClientAuthenticationService
import identitychaining.zio.core.service.{GrantTypeService, OutgoingHttpService}
import identitychaining.zio.http.client.{HttpKeyResolutionService, ZioHttpOutgoingHttpService}
import identitychaining.zio.http.server.AuthorizationServerRoutes
import identitychaining.zio.testkit.ZioClients.*
import identitychaining.zio.testkit.ZioDomainA.*
import identitychaining.zio.testkit.ZioDomainB.*

/** Domain A's AS, domain B's AS and B's API (publishing RFC 9728 metadata), each behind its routes, on one in-memory
  * zio-http client. B's AS fetches A's keys through A's metadata, over the same client.
  */
object InMemoryNetwork {

  val api: HttpsUrl = valid(HttpsUrl.either("https://api.b.example/"))

  private val resourceMetadata =
    s"""{"resource":"$api","authorization_servers":["$bIssuer"],"scopes_supported":["read"]}"""

  private val apiRoutes: Routes[Any, Nothing] = Routes(
    Method.GET / ".well-known" / "oauth-protected-resource" -> Handler.succeed(Response.json(resourceMetadata))
  )

  def make: UIO[Client] =
    for {
      hosts <- Promise.make[Nothing, Map[String, Routes[Any, Nothing]]]
      client = HandlerClient { request =>
        hosts.await.flatMap(all => ZIO.scoped(all(request.url.host.getOrElse("")).runZIO(request)))
      }
      resolver <- HttpKeyResolutionService
        .make()
        .provide(ZLayer.succeed[OutgoingHttpService](ZioHttpOutgoingHttpService(client)))
      a        <- tokenExchangeService()
      aClients <- clientsAt(aIssuer, aTokenEndpoint)
      b        <- accessTokenService(
        domains = List(trustedA.copy(keys = KeySource.Remote(RemoteKeyLocation.FromMetadata(aIssuer)))),
        keys = resolver
      )
      bClients <- clientsAt(bIssuer, bTokenEndpoint)
      _        <- hosts.succeed(
        Map(
          "as.a.example"  -> routes(aIssuer, aTokenEndpoint, aJwksUri, a, aClients, JWKSet(aKey.toPublicJWK)),
          "as.b.example"  -> routes(bIssuer, bTokenEndpoint, bJwksUri, b, bClients, JWKSet(bKey.toPublicJWK)),
          "api.b.example" -> apiRoutes
        )
      )
    } yield client

  private def routes(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      jwksUri: HttpsUrl,
      handler: GrantTypeService,
      clients: ClientAuthenticationService,
      keys: JWKSet
  ): Routes[Any, Nothing] =
    valid(
      AuthorizationServerRoutes(
        List(handler),
        MetadataService
          .authorizationServerMetadata(issuer, tokenEndpoint, List(handler.grantType), clients.methods, Some(jwksUri)),
        Some(keys)
      )
    )
}
