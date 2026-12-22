package identitychaining.authorizationserver.wiring

import cats.effect.IO
import com.comcast.ip4s.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.nimbusds.jose.jwk.ECKey
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.HexFormat
import munit.CatsEffectSuite
import org.typelevel.log4cats.LoggerFactory
import org.typelevel.log4cats.slf4j.Slf4jFactory
import scala.concurrent.duration.*
import scala.util.Using
import org.http4s.headers.Authorization
import org.http4s.implicits.*
import org.http4s.{BasicCredentials, HttpRoutes, Method, Request, Response, Status, UrlForm}

import identitychaining.authorizationserver.config.{AppConfig, Registrations, ServerSettings}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.GrantType
import identitychaining.core.domain.tokenexchange.TokenExchangeResponse
import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.core.json.readJson
import identitychaining.core.service.TokenRequestLimiter
import identitychaining.testkit.TestValues.*
import identitychaining.testkit.{DomainA, DomainB}

class ApplicationSuite extends CatsEffectSuite {

  private val secretSha256 = HexFormat
    .of()
    .formatHex(MessageDigest.getInstance("SHA-256").digest(clientSecret.value.getBytes(StandardCharsets.UTF_8)))

  private val client = s"""{"client_id": "$clientId", "secret_sha256": "$secretSha256"}"""
  private val target = s"""{"id": "b", "issuer": "$bIssuer", "resources": ["$bAsResource"]}"""
  private val aJwks  = s"""{"keys": [${aKey.toPublicJWK.toJSONString}]}"""
  private def trusted(keys: String = s"""{"jwks": $aJwks}""") =
    s"""{"id": "a", "issuer": "$aIssuer", "keys": $keys, "copy_claims": ["email"]}"""

  private def file(clients: List[String] = List(client), targets: List[String] = Nil, trust: List[String] = Nil) =
    s"""{
       |  "clients": [${clients.mkString(", ")}],
       |  "target_domains": [${targets.mkString(", ")}],
       |  "trusted_domains": [${trust.mkString(", ")}]
       |}""".stripMargin

  private def read(json: String): Either[String, Registrations] =
    Registrations.parse(json)

  /** Domain A's AS (its key signs the access tokens it exchanges) or domain B's, with these registrations. */
  private def wire(json: String, asDomainA: Boolean): IO[Either[String, HttpRoutes[IO]]] = {
    val domain: (IssuerId, HttpsUrl, HttpsUrl, ECKey) =
      if (asDomainA) (aIssuer, aTokenEndpoint, aJwksUri, aKey) else (bIssuer, bTokenEndpoint, bJwksUri, bKey)
    val (issuer, endpoint, jwksUri, key) = domain
    val config                           = AppConfig(
      ServerSettings(ipv4"127.0.0.1", port"8080", issuer, endpoint, jwksUri, signingKey(key)),
      valid(read(json))
    )
    for {
      replay  <- InMemoryReplayProtectionService.make[IO]
      limiter <- TokenRequestLimiter.make[IO](config.server.maxTokenRequests)
    } yield Application.routes[IO](config, StaticKeyResolutionService[IO](), replay, limiter)
  }

  // Both test domains have their token endpoint at /auth/token; the routes match on the path.
  private def token(routes: HttpRoutes[IO], form: UrlForm): IO[Response[IO]] =
    routes.orNotFound.run(
      Request[IO](Method.POST, uri"/auth/token")
        .putHeaders(Authorization(BasicCredentials(clientId, clientSecret.value)))
        .withEntity(form)
    )

  private def body[A: JsonValueCodec](r: Response[IO]): IO[A] =
    r.as[String].map(b => valid(readJson[A](b.getBytes(StandardCharsets.UTF_8))))

  test("the registrations file is read into domain values; absent lists are empty") {
    val r = valid(read(s"""{"clients": [$client], "target_domains": [$target]}"""))
    assertEquals(r.clients.map(_.id), List(clientId))
    assertEquals(r.targetDomains.map(d => (d.id, d.resources)), List((domainB, Set(bAsResource))))
    assertEquals(r.trustedDomains, Nil)
  }

  test("a bad registration is refused, naming the entry") {
    val error = read(file(targets = List(target.replace(bIssuer, "http://as.b.example")))).left.toOption
    assert(error.exists(_.contains("target domain b: issuer")), error)
    val keys = read(file(trust = List(trusted(s"""{"jwks": $aJwks, "issuer_metadata": "$aIssuer"}""")))).left.toOption
    assert(keys.exists(_.contains("trusted domain a: keys: give exactly one")), keys)
  }

  test("a server with no domains is refused: it would serve no grant") {
    wire(file(), asDomainA = true).map(r => assert(r.left.exists(_.startsWith("no grant to serve")), r))
  }

  test("two clients with one id are refused") {
    wire(file(clients = List(client, client), targets = List(target)), asDomainA = true).map(r => assert(r.isLeft))
  }

  test("metadata lists the grants the registrations turn on") {
    for {
      routes   <- wire(file(targets = List(target), trust = List(trusted())), asDomainA = true).map(valid)
      response <- routes.orNotFound.run(
        Request[IO](Method.GET, uri"/.well-known/oauth-authorization-server/auth")
      )
      metadata <- body[AuthorizationServerMetadata](response)
    } yield assertEquals(
      metadata.grantTypesSupported.toSet,
      Set(GrantType.TokenExchange.value, GrantType.JwtBearer.value)
    )
  }

  test("as domain A, a client exchanges an access token for a JWT authorization grant") {
    for {
      routes   <- wire(file(targets = List(target)), asDomainA = true).map(valid)
      response <- token(
        routes,
        UrlForm(
          "grant_type"         -> GrantType.TokenExchange.value,
          "subject_token"      -> DomainA.accessToken().value,
          "subject_token_type" -> TokenTypeId.AccessToken,
          "resource"           -> bAsResource
        )
      )
      grant <- body[TokenExchangeResponse](response).map(_.jwtAuthorizationGrant)
    } yield assertEquals(claimsOf(grant.value)._2.getAudience.get(0), bIssuer: String)
  }

  test("as domain B, a client gets an access token for domain A's grant, once") {
    for {
      routes <- wire(file(trust = List(trusted())), asDomainA = false).map(valid)
      form = UrlForm(
        "grant_type" -> GrantType.JwtBearer.value,
        "assertion"  -> DomainB.grant(),
        "resource"   -> bApi
      )
      first  <- token(routes, form)
      access <- body[AccessTokenResponse](first).map(_.accessToken)
      second <- token(routes, form)
    } yield {
      assertEquals(claimsOf(access.value)._2.getIssuer, bIssuer: String)
      assertEquals(claimsOf(access.value)._2.getAudience.get(0), bApi: String)
      assertEquals(second.status, Status.BadRequest)
    }
  }

  test("told to stop, the server says it is not ready but still answers until the drain is over") {
    given LoggerFactory[IO] = Slf4jFactory.create[IO]
    val config              = AppConfig(
      ServerSettings(
        ipv4"127.0.0.1",
        port"0",
        bIssuer,
        bTokenEndpoint,
        bJwksUri,
        signingKey(bKey),
        shutdownDrain = PositiveDuration(2, SECONDS)
      ),
      valid(read(file(trust = List(trusted()))))
    )
    // A connection kept open would hold up the stop for the time requests in flight get.
    def get(port: Int, path: String): IO[Int] =
      IO.blocking {
        val request = HttpRequest.newBuilder(URI.create(s"http://127.0.0.1:$port$path")).build()
        Using.resource(HttpClient.newHttpClient())(_.send(request, HttpResponse.BodyHandlers.discarding()).statusCode)
      }
    Application.server[IO](config).allocated.flatMap { (server, stop) =>
      val port                    = server.address.getPort
      def untilNotReady: IO[Unit] = get(port, "/health/ready").flatMap {
        case 503 => IO.unit
        case _   => IO.sleep(20.millis) *> untilNotReady
      }
      for {
        before  <- get(port, "/health/ready")
        stopped <- stop.timed.start
        _       <- untilNotReady.timeout(1500.millis)
        live    <- get(port, "/health/live")
        took    <- stopped.joinWithNever.map(_._1)
        after   <- get(port, "/health/live").attempt
      } yield {
        assertEquals((before, live), (200, 200))
        assert(took >= 2.seconds && took < 10.seconds, took)
        assert(after.isLeft, after)
      }
    }
  }
}
