package identitychaining.authorizationserver.wiring

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.nimbusds.jose.jwk.ECKey
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.util.HexFormat
import java.security.MessageDigest
import scala.concurrent.duration.SECONDS
import zio.http.{Body, Client, Headers, Request, Response, Routes, URL}
import zio.stream.ZStream
import zio.test.{Spec, TestAspect, ZIOSpecDefault, assertTrue}
import zio.{Promise, Task, UIO, ZIO}

import identitychaining.authorizationserver.config.{AppConfig, Registrations, ServerSettings}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType}
import identitychaining.core.domain.tokenexchange.TokenExchangeResponse
import identitychaining.core.http.BasicToken
import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.core.json.readJson
import identitychaining.core.service.TokenRequestLimiter
import identitychaining.http.server.{HealthRoutes, Readiness, RequestIdMiddleware}
import identitychaining.testkit.{DomainA, DomainB}
import identitychaining.testkit.TestValues.*

object ApplicationSpec extends ZIOSpecDefault {

  private val secretSha256 =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(clientSecret.value.getBytes(UTF_8)))

  private val client  = s"""{"client_id": "$clientId", "secret_sha256": "$secretSha256"}"""
  private val target  = s"""{"id": "b", "issuer": "$bIssuer", "resources": ["$bAsResource"]}"""
  private val trusted =
    s"""{"id": "a", "issuer": "$aIssuer", "keys": {"jwks": {"keys": [${aKey.toPublicJWK.toJSONString}]}}}"""

  private def file(clients: List[String] = List(client), targets: List[String] = Nil, trust: List[String] = Nil) =
    s"""{
       |  "clients": [${clients.mkString(", ")}],
       |  "target_domains": [${targets.mkString(", ")}],
       |  "trusted_domains": [${trust.mkString(", ")}]
       |}""".stripMargin

  /** Domain A's AS (its key signs the access tokens it exchanges) or domain B's, with these registrations. */
  private def wire(json: String, asDomainA: Boolean): UIO[Either[String, Routes[Any, Nothing]]] = {
    val domain: (IssuerId, HttpsUrl, HttpsUrl, ECKey) =
      if (asDomainA) (aIssuer, aTokenEndpoint, aJwksUri, aKey) else (bIssuer, bTokenEndpoint, bJwksUri, bKey)
    val (issuer, endpoint, jwksUri, key) = domain
    val config                           = AppConfig(
      ServerSettings("127.0.0.1", 8080, issuer, endpoint, jwksUri, signingKey(key)),
      valid(Registrations.parse(json))
    )
    for {
      replay  <- InMemoryReplayProtectionService.make
      limiter <- TokenRequestLimiter.make(config.server.maxTokenRequests)
    } yield Application.routes(config, StaticKeyResolutionService, replay, limiter)
  }

  // Both test domains have their token endpoint at /auth/token; the routes match on the path.
  private def tokenRequest(form: (String, String)*): Request =
    Request
      .post(
        "/auth/token",
        Body.fromString(form.map((name, value) => s"$name=${URLEncoder.encode(value, UTF_8)}").mkString("&"))
      )
      .copy(headers =
        Headers(
          "Content-Type"  -> "application/x-www-form-urlencoded",
          "Authorization" -> s"Basic ${BasicToken.encode(BasicCredentials(clientId, clientSecret.value))}"
        )
      )

  private def run(routes: Routes[Any, Nothing], request: Request): UIO[Response] = ZIO.scoped(routes.runZIO(request))

  private def body[A: JsonValueCodec](r: Response): Task[A] =
    r.body.asArray.map(b => valid(readJson[A](b)))

  private val wiring = suite("wiring")(
    test("a server with no domains is refused: it would serve no grant") {
      wire(file(), asDomainA = true).map(r => assertTrue(r.left.exists(_.startsWith("no grant to serve"))))
    },
    test("two clients with one id are refused") {
      wire(file(clients = List(client, client), targets = List(target)), asDomainA = true)
        .map(r => assertTrue(r.isLeft))
    },
    test("metadata lists the grants the registrations turn on") {
      for {
        routes   <- wire(file(targets = List(target), trust = List(trusted)), asDomainA = true).map(valid)
        response <- run(routes, Request.get("/.well-known/oauth-authorization-server/auth"))
        metadata <- body[AuthorizationServerMetadata](response)
      } yield assertTrue(
        metadata.grantTypesSupported.toSet == Set(GrantType.TokenExchange.value, GrantType.JwtBearer.value)
      )
    },
    test("as domain A, a client exchanges an access token for a JWT authorization grant") {
      for {
        routes   <- wire(file(targets = List(target)), asDomainA = true).map(valid)
        response <- run(
          routes,
          tokenRequest(
            "grant_type"         -> GrantType.TokenExchange.value,
            "subject_token"      -> DomainA.accessToken().value,
            "subject_token_type" -> TokenTypeId.AccessToken,
            "resource"           -> bAsResource
          )
        )
        exchanged <- body[TokenExchangeResponse](response)
        audience = claimsOf(exchanged.jwtAuthorizationGrant.value)._2.getAudience.get(0)
      } yield assertTrue(audience == bIssuer)
    },
    test("as domain B, a client gets an access token for domain A's grant, once") {
      val request = tokenRequest(
        "grant_type" -> GrantType.JwtBearer.value,
        "assertion"  -> DomainB.grant(),
        "resource"   -> bApi
      )
      for {
        routes <- wire(file(trust = List(trusted)), asDomainA = false).map(valid)
        first  <- run(routes, request)
        second <- run(routes, request)
        token  <- body[AccessTokenResponse](first)
        claims = claimsOf(token.accessToken.value)._2
      } yield assertTrue(
        claims.getIssuer == bIssuer,
        claims.getAudience.get(0) == bApi,
        second.status.code == 400
      )
    }
  )

  private val server = suite("the HTTP server")(
    test("serves the routes on the port it reports, and refuses a body that is too large") {
      ZIO.scoped {
        for {
          routes    <- wire(file(trust = List(trusted)), asDomainA = false).map(valid)
          bound     <- Promise.make[Nothing, Int]
          readiness <- Readiness.make
          _         <- HttpServer
            .serve("127.0.0.1", 0, (routes ++ HealthRoutes.routes(readiness)) @@ RequestIdMiddleware)(
              bound.succeed(_).unit
            )
            .forkScoped
          port <- bound.await
          at = (request: Request) =>
            request.copy(url = URL.decode(s"http://127.0.0.1:$port${request.path}").toOption.get)
          http    <- ZIO.service[Client]
          health  <- http(at(Request.get("/health/ready"))).flatMap(_.body.asString)
          unknown <- http(at(Request.get("/nothing")))
          granted <- http(
            at(
              tokenRequest(
                "grant_type" -> GrantType.JwtBearer.value,
                "assertion"  -> DomainB.grant(),
                "resource"   -> bApi
              )
            )
          )
          zeros = ZStream.repeat('0'.toByte).take(80L * 1024)
          tooLarge <- http(at(tokenRequest().copy(body = Body.fromStreamChunked(zeros))))
        } yield assertTrue(
          health == """{"status":"UP"}""",
          unknown.status.code == 404,
          List(unknown, granted, tooLarge).forall(_.headers.contains("X-Request-Id")),
          granted.status.code == 200,
          tooLarge.status.code == 413
        )
      }
    }.provide(Client.default),
    test("told to stop, it says it is not ready but still answers until the drain is over") {
      ZIO.scoped {
        for {
          bound     <- Promise.make[Nothing, Int]
          draining  <- Promise.make[Nothing, Unit]
          stop      <- Promise.make[Nothing, Unit]
          readiness <- Readiness.make
          server    <- HttpServer
            .serve(
              "127.0.0.1",
              0,
              HealthRoutes.routes(readiness),
              beforeStop = readiness.drain(PositiveDuration(0, SECONDS)) *> draining.succeed(()) *> stop.await
            )(bound.succeed(_).unit)
            .fork
          port <- bound.await
          http <- ZIO.service[Client]
          get = (path: String) =>
            http(Request.get(URL.decode(s"http://127.0.0.1:$port$path").toOption.get)).map(_.status.code)
          before  <- get("/health/ready")
          stopped <- server.interrupt.fork
          _       <- draining.await
          ready   <- get("/health/ready")
          live    <- get("/health/live")
          _       <- stop.succeed(())
          _       <- stopped.join
          after   <- get("/health/live").either
        } yield assertTrue(before == 200, ready == 503, live == 200, after.isLeft)
      }
    }.provide(Client.default)
  )

  // The tokens are made with the system's time, and the server is a real one.
  def spec: Spec[Any, Any] = suite("Application")(wiring, server) @@ TestAspect.withLiveClock
}
