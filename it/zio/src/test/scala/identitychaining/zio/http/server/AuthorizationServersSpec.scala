package identitychaining.zio.http.server

import com.github.plokhotnyuk.jsoniter_scala.core.readFromString
import com.nimbusds.jose.jwk.JWKSet
import zio.http.{Body, Client, Headers, Request, Response, URL}
import zio.test.{Spec, ZIOSpecDefault, assertTrue}
import zio.{Task, ZIO}

import identitychaining.core.domain.TokenTypeId
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType}
import identitychaining.core.http.BasicToken
import identitychaining.testkit.TestValues.*
import identitychaining.zio.testkit.InMemoryNetwork

/** Both ASes behind their routes: token endpoint, metadata and JWK Set at the URLs the metadata advertises. */
object AuthorizationServersSpec extends ZIOSpecDefault {

  private def send(http: Client, request: Request): Task[(Response, String)] =
    ZIO.scoped(http(request).flatMap(r => r.body.asString.map((r, _))))

  private def url(s: String): URL = URL.decode(s).fold(throw _, identity)

  private def get(address: String): Task[String] =
    InMemoryNetwork.make.flatMap(send(_, Request.get(url(address)))).map(_._2)

  private def metadataOf(host: String): Task[AuthorizationServerMetadata] =
    get(s"https://$host/.well-known/oauth-authorization-server/auth")
      .map(readFromString[AuthorizationServerMetadata](_))

  def spec: Spec[Any, Any] = suite("both authorization servers")(
    test("A's metadata has identity_chaining_requested_token_types_supported") {
      metadataOf("as.a.example").map { md =>
        assertTrue(
          md.identityChainingRequestedTokenTypesSupported == Some(List(TokenTypeId.Jwt)),
          md.grantTypesSupported == List(GrantType.TokenExchange.value),
          md.tokenEndpointAuthMethodsSupported ==
            Some(List("client_secret_basic", "client_secret_post", "private_key_jwt"))
        )
      }
    },
    test("B's metadata does not claim token exchange") {
      metadataOf("as.b.example").map { md =>
        assertTrue(
          md.grantTypesSupported == List(GrantType.JwtBearer.value),
          md.identityChainingRequestedTokenTypesSupported.isEmpty
        )
      }
    },
    test("a wrong client secret gets 401 with a Basic challenge") {
      val headers = Headers(
        "Content-Type"  -> "application/x-www-form-urlencoded",
        "Authorization" -> s"Basic ${BasicToken.encode(BasicCredentials(clientId, "wrong"))}"
      )
      val body = Body.fromString("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange")
      InMemoryNetwork.make
        .flatMap(send(_, Request.post(url("https://as.a.example/auth/token"), body).copy(headers = headers)))
        .map { (response, text) =>
          assertTrue(
            response.status.code == 401,
            text.contains("invalid_client"),
            response.headers.get("WWW-Authenticate").isDefined
          )
        }
    },
    test("JWK Sets are served at jwks_uri, public keys only") {
      get("https://as.a.example/auth/jwks").map(JWKSet.parse(_)).map { keys =>
        assertTrue(keys.getKeys.size == 1, !keys.getKeys.get(0).isPrivate)
      }
    }
  )
}
