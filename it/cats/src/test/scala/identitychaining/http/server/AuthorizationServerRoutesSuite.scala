package identitychaining.http.server

import cats.effect.IO
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.nimbusds.jose.jwk.JWKSet
import munit.CatsEffectSuite
import org.http4s.headers.{`Content-Type`, Authorization}
import org.http4s.{BasicCredentials as HttpBasic, *}
import org.typelevel.ci.CIString
import org.typelevel.log4cats.LoggerFactory
import org.typelevel.log4cats.testing.TestingLoggerFactory

import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.GrantType
import identitychaining.testkit.InMemoryNetwork
import identitychaining.testkit.TestValues.*

/** Both ASes behind their routes: token endpoint, metadata and JWK Set at the URLs the metadata advertises. */
class AuthorizationServerRoutesSuite extends CatsEffectSuite {

  private given LoggerFactory[IO] = TestingLoggerFactory.atomic[IO]()

  test("metadata is served at the RFC 8414 path, with identity_chaining_requested_token_types_supported") {
    for {
      http <- InMemoryNetwork()
      body <- http.expect[String](
        Uri.unsafeFromString("https://as.a.example/.well-known/oauth-authorization-server/auth")
      )
    } yield {
      val md = readFromString[AuthorizationServerMetadata](body)
      assertEquals(md.identityChainingRequestedTokenTypesSupported, Some(List(TokenTypeId.Jwt)))
      assertEquals(md.grantTypesSupported, List(GrantType.TokenExchange.value))
      assertEquals(
        md.tokenEndpointAuthMethodsSupported,
        Some(List("client_secret_basic", "client_secret_post", "private_key_jwt"))
      )
      assert(body.contains("\"identity_chaining_requested_token_types_supported\""), body)
    }
  }

  test("B's metadata does not claim token exchange") {
    for {
      http <- InMemoryNetwork()
      body <- http.expect[String](
        Uri.unsafeFromString("https://as.b.example/.well-known/oauth-authorization-server/auth")
      )
    } yield {
      val md = readFromString[AuthorizationServerMetadata](body)
      assertEquals(md.grantTypesSupported, List(GrantType.JwtBearer.value))
      assertEquals(md.identityChainingRequestedTokenTypesSupported, None)
    }
  }

  test("the token route: form only, no-store, unsupported grant types, Basic challenge") {
    val url = Uri.unsafeFromString("https://as.a.example/auth/token")
    for {
      http <- InMemoryNetwork()
      json <- http
        .run(Request[IO](Method.POST, url).withEntity("{}").withContentType(`Content-Type`(MediaType.application.json)))
        .use(r => IO.pure(r.status.code))
      other <- http.run(Request[IO](Method.POST, url).withEntity(UrlForm("grant_type" -> "password"))).use { r =>
        r.as[String]
          .map(b => (r.status.code, b, r.headers.get(CIString("Cache-Control")).map(_.head.value)))
      }
      challenged <- http
        .run(
          Request[IO](Method.POST, url)
            .withEntity(UrlForm("grant_type" -> GrantType.TokenExchange.value))
            .putHeaders(Authorization(HttpBasic(clientId, "wrong")))
        )
        .use(r => IO.pure((r.status.code, r.headers.get(CIString("WWW-Authenticate")).isDefined)))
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
      http <- InMemoryNetwork()
      body <- http.expect[String](Uri.unsafeFromString("https://as.a.example/auth/jwks"))
    } yield {
      val set = JWKSet.parse(body)
      assertEquals(set.getKeys.size, 1)
      assert(!set.getKeys.get(0).isPrivate)
    }
  }
}
