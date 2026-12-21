package identitychaining.client

import cats.effect.{IO, Ref}
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.nimbusds.jose.jwk.JWKSet
import munit.CatsEffectSuite
import org.http4s.client.Client
import org.http4s.dsl.io.*
import org.http4s.headers.{`Content-Type`, Authorization}
import org.http4s.{BasicCredentials as HttpBasic, *}
import org.typelevel.log4cats.LoggerFactory
import org.typelevel.log4cats.testing.TestingLoggerFactory

import identitychaining.IdentityChaining
import identitychaining.http.AuthorizationServerRoutes
import identitychaining.keys.{KeyResolver, KeySource, RemoteKeys}
import identitychaining.metadata.AuthorizationServerMetadata
import identitychaining.model.*
import identitychaining.oauth.GrantHandler
import identitychaining.testkit.Fixtures.*

/** Both ASes behind their routes, and B's API publishing RFC 9728 metadata. B's AS fetches A's keys through A's
  * metadata, and the client does the whole flow of RFC 10092 section 2.1.
  */
class EndToEndSuite extends CatsEffectSuite {

  private given LoggerFactory[IO]            = TestingLoggerFactory.atomic[IO]()
  private given CanEqual[Method, Method]     = CanEqual.derived
  private given CanEqual[Uri.Path, Uri.Path] = CanEqual.derived

  private val api = valid(HttpsUrl.either("https://api.b.example/"))

  private def routes(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      jwksUri: HttpsUrl,
      handler: GrantHandler[IO],
      clients: identitychaining.oauth.ClientAuthenticator[IO],
      keys: JWKSet
  ): HttpRoutes[IO] =
    valid(
      AuthorizationServerRoutes[IO](
        List(handler),
        AuthorizationServerMetadata.of(issuer, tokenEndpoint, List(handler), clients, Some(jwksUri)),
        Some(keys)
      )
    )

  private val resourceMetadata =
    s"""{"resource":"$api","authorization_servers":["$bIssuer"],"scopes_supported":["read"]}"""

  /** All three hosts on one in-memory client. B's AS reaches A's AS through `self`. */
  private def network: IO[Client[IO]] =
    Ref.of[IO, Option[Client[IO]]](None).flatMap { self =>
      val lazyClient = Client[IO](req => cats.effect.Resource.eval(self.get).flatMap(_.get.run(req)))
      for {
        aClients <- clientsAt(aIssuer, aTokenEndpoint)
        aEp      <- exchangeEndpoint()
        resolver <- KeyResolver.http[IO](lazyClient)
        bEp      <- redemptionEndpoint(
          domains = List(trustedA.copy(keys = KeySource.Remote(RemoteKeys.FromMetadata(aIssuer)))),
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

  private val creds = ClientCredentials.SecretBasic(clientId, clientSecret)

  test("discover B's AS, exchange at A, redeem at B (RFC 10092 section 2.1)") {
    for {
      http <- network
      c = new ChainingClient[IO](http)
      servers <- c.authorizationServers(api)
      issuerB <- IO.fromEither(
        servers.leftMap(e => new Exception(e.toString)).flatMap(_.headOption.toRight(new Exception("none")))
      )
      asB   <- c.authorizationServer(issuerB).map(_.fold(e => fail(e.toString), identity))
      asA   <- c.authorizationServer(aIssuer).map(_.fold(e => fail(e.toString), identity))
      grant <- c
        .exchange(asA, creds, accessToken(), TokenTypeId.AccessToken, Some(bAsResource), None, Some(scopes("read")))
        .map(_.fold(e => fail(e.toString), identity))
      token <- c.redeem(asB, creds, grant, resource = Some(bApi)).map(_.fold(e => fail(e.toString), identity))
    } yield {
      assertEquals(asB, AuthorizationServer(bIssuer, bTokenEndpoint))
      assertEquals(grant.expiresIn, Some(60L))
      assertEquals(token.tokenType, "Bearer")
      val claims = claimsOf(token.token)._2
      assertEquals(claims.getSubject, "a/johndoe@a.example")
      assertEquals(claims.getStringClaim("scope"), "read")
    }
  }

  test("an OAuth error comes back as one") {
    for {
      http <- network
      c = new ChainingClient[IO](http)
      res <- c.exchange(
        AuthorizationServer(aIssuer, aTokenEndpoint),
        ClientCredentials.SecretBasic(clientId, valid(ClientSecret.either("wrong"))),
        accessToken(),
        TokenTypeId.AccessToken,
        Some(bAsResource),
        None
      )
    } yield assertEquals(
      res.left.toOption.collect { case ChainingClientError.OAuth(s, e, _) => (s, e) },
      Some((401, "invalid_client"))
    )
  }

  test("metadata is served at the RFC 8414 path, with identity_chaining_requested_token_types_supported") {
    for {
      http <- network
      body <- http.expect[String](
        Uri.unsafeFromString("https://as.a.example/.well-known/oauth-authorization-server/auth")
      )
    } yield {
      val md = readFromString[AuthorizationServerMetadata](body)
      assertEquals(md.identityChainingRequestedTokenTypesSupported, Some(List(IdentityChaining.JwtTokenType)))
      assertEquals(md.grantTypesSupported, List(IdentityChaining.TokenExchangeGrantType))
      assertEquals(md.tokenEndpointAuthMethodsSupported, Some(List("client_secret_basic")))
      assert(body.contains("\"identity_chaining_requested_token_types_supported\""), body)
    }
  }

  test("B's metadata does not claim token exchange") {
    for {
      http <- network
      body <- http.expect[String](
        Uri.unsafeFromString("https://as.b.example/.well-known/oauth-authorization-server/auth")
      )
    } yield {
      val md = readFromString[AuthorizationServerMetadata](body)
      assertEquals(md.grantTypesSupported, List(IdentityChaining.JwtBearerGrantType))
      assertEquals(md.identityChainingRequestedTokenTypesSupported, None)
    }
  }

  test("the token route: form only, no-store, unsupported grant types, Basic challenge") {
    val url = Uri.unsafeFromString("https://as.a.example/auth/token")
    for {
      http <- network
      json <- http
        .run(Request[IO](Method.POST, url).withEntity("{}").withContentType(`Content-Type`(MediaType.application.json)))
        .use(r => IO.pure(r.status.code))
      other <- http.run(Request[IO](Method.POST, url).withEntity(UrlForm("grant_type" -> "password"))).use { r =>
        r.as[String]
          .map(b => (r.status.code, b, r.headers.get(org.typelevel.ci.CIString("Cache-Control")).map(_.head.value)))
      }
      challenged <- http
        .run(
          Request[IO](Method.POST, url)
            .withEntity(UrlForm("grant_type" -> IdentityChaining.TokenExchangeGrantType))
            .putHeaders(Authorization(HttpBasic(clientId, "wrong")))
        )
        .use(r => IO.pure((r.status.code, r.headers.get(org.typelevel.ci.CIString("WWW-Authenticate")).isDefined)))
    } yield {
      assertEquals(json, 400)
      assertEquals(other._1, 400)
      assert(other._2.contains("unsupported_grant_type"), other._2)
      assertEquals(other._3, Some("no-store"))
      assertEquals(challenged, (401, true))
    }
  }

  test("JWK Sets are served at jwks_uri, public keys only") {
    for {
      http <- network
      body <- http.expect[String](Uri.unsafeFromString("https://as.a.example/auth/jwks"))
    } yield {
      val set = JWKSet.parse(body)
      assertEquals(set.getKeys.size, 1)
      assert(!set.getKeys.get(0).isPrivate)
    }
  }

  test("RFC 9728 metadata URL puts the well-known segment before the path") {
    assertEquals(
      ChainingClient
        .protectedResourceMetadataUrl(valid(HttpsUrl.either("https://api.b.example/tenant/1")))
        .map(u => u: String),
      Right("https://api.b.example/.well-known/oauth-protected-resource/tenant/1")
    )
    assert(ChainingClient.protectedResourceMetadataUrl(valid(HttpsUrl.either("https://api.b.example/?x=1"))).isLeft)
  }
}
