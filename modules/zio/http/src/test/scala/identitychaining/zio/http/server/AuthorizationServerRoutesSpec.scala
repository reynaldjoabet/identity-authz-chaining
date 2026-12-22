package identitychaining.zio.http.server

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.nimbusds.jose.jwk.JWKSet
import zio.http.{Body, Headers, Request, Response, Routes}
import zio.stream.ZStream
import zio.test.{Spec, ZIOSpecDefault, assertTrue}
import zio.{Chunk, IO, Ref, Task, ZIO}

import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, GrantType, OAuthError, TokenRequestForm}
import identitychaining.core.service.MetadataService
import identitychaining.testkit.TestValues.*
import identitychaining.zio.core.service.GrantTypeService

/** How the routes read requests, with a handler that refuses each one with what it was given. The grants themselves,
  * behind the routes, are tested in `it`.
  */
object AuthorizationServerRoutesSpec extends ZIOSpecDefault {

  private def handlerFor(seen: Ref[List[(Option[BasicCredentials], TokenRequestForm)]]): GrantTypeService =
    new GrantTypeService {
      type Response = AccessTokenResponse
      def grantType: GrantType                               = GrantType.JwtBearer
      def responseCodec: JsonValueCodec[AccessTokenResponse] = summon[JsonValueCodec[AccessTokenResponse]]

      def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[OAuthError, AccessTokenResponse] =
        seen.update((basic, form) :: _) *>
          ZIO.fromEither(form.optional("scope")) *>
          ZIO.fail(OAuthError.invalidGrant("reached the handler"))
    }

  private def routes(
      issuer: IssuerId = bIssuer,
      token: HttpsUrl = bTokenEndpoint,
      jwksUri: HttpsUrl = bJwksUri,
      maxBodyBytes: ByteLimit = ByteLimit(256)
  ): Task[(Routes[Any, Nothing], Ref[List[(Option[BasicCredentials], TokenRequestForm)]])] =
    for {
      seen <- Ref.make(List.empty[(Option[BasicCredentials], TokenRequestForm)])
      handler  = handlerFor(seen)
      metadata = MetadataService.authorizationServerMetadata(
        issuer,
        token,
        List(handler.grantType),
        List(ClientAuthMethod.SecretBasic),
        Some(jwksUri)
      )
      built <- ZIO
        .fromEither(AuthorizationServerRoutes(List(handler), metadata, Some(JWKSet(bKey.toPublicJWK)), maxBodyBytes))
        .mapError(IllegalStateException(_))
    } yield (built, seen)

  private def run(routes: Routes[Any, Nothing], request: Request): Task[(Response, String)] =
    ZIO.scoped(routes.runZIO(request)).flatMap(r => r.body.asString.map((r, _)))

  private def post(
      body: Body,
      contentType: String = "application/x-www-form-urlencoded",
      authorization: Option[String] = None
  ): Task[(Response, String, List[(Option[BasicCredentials], TokenRequestForm)])] =
    for {
      (app, seen) <- routes()
      typed   = Headers("Content-Type" -> contentType)
      headers = authorization.fold(typed)(value => typed ++ Headers("Authorization" -> value))
      (response, text) <- run(app, Request.post("/auth/token", body).copy(headers = headers))
      reached          <- seen.get
    } yield (response, text, reached)

  private val jwtBearer = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"

  private val tokenRequests = suite("a token request")(
    test("is a form, whatever the case of the media type (RFC 9110 section 8.3.1)") {
      for {
        json  <- post(Body.fromString("{}"), "application/json")
        upper <- post(Body.fromString(jwtBearer), "Application/X-WWW-Form-Urlencoded; charset=UTF-8")
      } yield assertTrue(json._1.status.code == 400, json._3.isEmpty, upper._3.size == 1)
    },
    test("with a repeated parameter is refused (RFC 6749 section 3.2)") {
      post(Body.fromString(s"$jwtBearer&scope=a&scope=b")).map { (response, body, _) =>
        assertTrue(response.status.code == 400, body.contains("invalid_request"))
      }
    },
    test("with a broken percent escape is refused") {
      post(Body.fromString(s"$jwtBearer&scope=%zz")).map { (response, body, reached) =>
        assertTrue(response.status.code == 400, body.contains("not a valid form"), reached.isEmpty)
      }
    },
    test("over the size limit gets 413, and the rest is not read") {
      for {
        read <- Ref.make(0)
        endless = ZStream.repeatZIOChunk(read.update(_ + 32).as(Chunk.fill(32)('x'.toByte)))
        (response, _, reached) <- post(Body.fromStreamChunked(endless))
        bytes                  <- read.get
      } yield assertTrue(response.status.code == 413, reached.isEmpty, bytes <= 512)
    },
    test("for a grant that is not served is refused, and no answer is stored") {
      post(Body.fromString("grant_type=password")).map { (response, body, _) =>
        assertTrue(
          response.status.code == 400,
          body.contains("unsupported_grant_type"),
          response.headers.get("Cache-Control") == Some("no-store")
        )
      }
    },
    test("may carry Basic credentials only (RFC 6749 section 2.3.1)") {
      for {
        basic  <- post(Body.fromString(jwtBearer), authorization = Some("bASIC Y2xpZW50JTNBYTpwKzE="))
        bearer <- post(Body.fromString(jwtBearer), authorization = Some("Bearer x"))
        broken <- post(Body.fromString(jwtBearer), authorization = Some("Basic %%%"))
      } yield assertTrue(
        basic._3.flatMap(_._1).map(b => (b.username, b.password)) == List(("client:a", "p 1")),
        List(bearer, broken).forall(_._3.isEmpty),
        List(bearer, broken).forall(_._1.status.code == 401),
        // The challenge names the scheme the client used (RFC 6749 section 5.2), and this AS knows no other.
        broken._1.headers.get("WWW-Authenticate").isDefined,
        bearer._1.headers.get("WWW-Authenticate").isEmpty
      )
    }
  )

  private val paths = suite("paths")(
    test("the metadata and the public keys are where the metadata says") {
      for {
        (app, _)       <- routes()
        (metadata, md) <- run(app, Request.get("/.well-known/oauth-authorization-server/auth"))
        (keys, set)    <- run(app, Request.get("/auth/jwks"))
        parsed = JWKSet.parse(set)
      } yield assertTrue(
        metadata.status.code == 200,
        md.contains(s""""issuer":"$bIssuer""""),
        keys.headers.get("Content-Type").exists(_.startsWith("application/jwk-set+json")),
        parsed.getKeys.size == 1,
        !parsed.getKeys.get(0).isPrivate
      )
    },
    test("an issuer that ends in a slash, or has an encoded or many-part path, is served at its own URLs") {
      val issuers = List(
        "https://as.example"            -> "/.well-known/oauth-authorization-server",
        "https://as.example/"           -> "/.well-known/oauth-authorization-server",
        "https://as.example/a/b"        -> "/.well-known/oauth-authorization-server/a/b",
        "https://as.example/tenant%201" -> "/.well-known/oauth-authorization-server/tenant%201"
      )
      ZIO
        .foreach(issuers) { (issuer, path) =>
          val base = issuer.stripSuffix("/")
          for {
            (app, _) <- routes(
              valid(IssuerId.either(issuer)),
              valid(HttpsUrl.either(s"$base/token")),
              valid(HttpsUrl.either(s"$base/jwks"))
            )
            metadata <- run(app, Request.get(path))
            keys     <- run(app, Request.get(s"${base.stripPrefix("https://as.example")}/jwks"))
          } yield (issuer, metadata._1.status.code, keys._1.status.code)
        }
        .map(all => assertTrue(all == issuers.map((issuer, _) => (issuer, 200, 200))))
    }
  )

  def spec: Spec[Any, Any] = suite("AuthorizationServerRoutes")(tokenRequests, paths)
}
