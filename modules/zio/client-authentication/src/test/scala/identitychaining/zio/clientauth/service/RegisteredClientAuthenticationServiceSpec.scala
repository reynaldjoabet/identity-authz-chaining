package identitychaining.zio.clientauth.service

import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}
import zio.test.{Spec, TestAspect, ZIOSpecDefault, assertTrue}
import zio.{Layer, Ref, ZIO, ZLayer}

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{AuthenticatedClient, RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.domain.oauth.{
  BasicCredentials,
  ClientAuthMethod,
  OAuthError,
  OAuthErrorCode,
  TokenRequestForm
}
import identitychaining.testkit.TestValues.*
import identitychaining.zio.clientauth.persistence.InMemoryClientRepository
import identitychaining.zio.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.zio.core.service.KeyResolutionService
import identitychaining.zio.testkit.ZioResults.*

object RegisteredClientAuthenticationServiceSpec extends ZIOSpecDefault {

  private val jwtClient  = ClientId("client-jwt")
  private val jwtKey     = ecKey("client-jwt-1")
  private val postClient = ClientId("client-post")
  private val postSecret = valid(ClientSecret.either("Pc2Z7rH8kq1sV3x9mN4bW6"))
  private val remote     = KeySource.Remote(RemoteKeyLocation.JwksUrl(aJwksUri))
  private val config     = ClientAuthenticationConfig(aIssuer, aTokenEndpoint)

  /** Provided to each test on its own, so no jti is shared between tests. */
  private def service(
      config: ClientAuthenticationConfig = config,
      jwtKeys: KeySource = KeySource.Static(jwks(jwtKey)),
      resolver: ZLayer[Any, Nothing, KeyResolutionService] = StaticKeyResolutionService.layer
  ): Layer[String, ClientAuthenticationService] =
    ZLayer.make[ClientAuthenticationService](
      RegisteredClientAuthenticationService.layer,
      ZLayer.succeed(config),
      InMemoryClientRepository.layer(
        List(
          RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)),
          RegisteredClient(postClient, RegisteredCredential.Secret(postSecret.hash, allowPost = true)),
          RegisteredClient(jwtClient, RegisteredCredential.PrivateKeyJwt(jwtKeys))
        )
      ),
      resolver,
      InMemoryReplayProtectionService.layer
    )

  private def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): ZIO[ClientAuthenticationService, Nothing, Either[OAuthError, Option[AuthenticatedClient]]] =
    ZIO.serviceWithZIO[ClientAuthenticationService](_.authenticate(basic, form).either)

  private def assertion(
      aud: String = aIssuer,
      iss: String = jwtClient,
      sub: String = jwtClient,
      typ: Option[String] = Some("client-authentication+jwt")
  ): String = {
    val now = Instant.now()
    sign(
      jwtKey,
      typ,
      JWTClaimsSet
        .Builder()
        .issuer(iss)
        .subject(sub)
        .audience(aud)
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plusSeconds(60)))
        .jwtID(UUID.randomUUID().toString)
        .build()
    )
  }

  private def jwtForm(a: String, extra: (String, String)*): TokenRequestForm =
    TokenRequestForm.of(
      (List("client_assertion_type" -> ClientAuthMethod.JwtClientAssertionType, "client_assertion" -> a) ++ extra)*
    )

  private val secrets = suite("client secrets")(
    test("client_secret_basic, with the same answer whether or not the client exists") {
      for {
        ok       <- authenticate(basic, TokenRequestForm.of())
        wrong    <- authenticate(Some(BasicCredentials(clientId, "wrong")), TokenRequestForm.of())
        unknown  <- authenticate(Some(BasicCredentials("nobody", clientSecret.value)), TokenRequestForm.of())
        mismatch <- authenticate(basic, TokenRequestForm.of("client_id" -> "someone-else"))
      } yield assertTrue(
        ok == Right(Some(AuthenticatedClient(clientId, ClientAuthMethod.SecretBasic))),
        wrong.left.toOption.flatMap(_.description) == Some("client authentication failed"),
        wrong.left.toOption.flatMap(_.description) == unknown.left.toOption.flatMap(_.description),
        wrong.left.exists(e => e.status == 401 && e.basicChallenge)
      ) && refusedWith(mismatch, "invalid_request")
    }.provide(service()),
    test("client_secret_post only where allowed") {
      for {
        allowed <- authenticate(
          None,
          TokenRequestForm.of("client_id" -> postClient, "client_secret" -> postSecret.value)
        )
        refused <- authenticate(
          None,
          TokenRequestForm.of("client_id" -> clientId, "client_secret" -> clientSecret.value)
        )
      } yield assertTrue(allowed.exists(_.exists(_.method == ClientAuthMethod.SecretPost))) &&
        refusedWith(refused, "invalid_client")
    }.provide(service()),
    test("no credentials is not an error here; two methods are (RFC 6749 section 2.3)") {
      for {
        none <- authenticate(None, TokenRequestForm.of("client_id" -> clientId))
        two  <- authenticate(basic, TokenRequestForm.of("client_secret" -> clientSecret.value))
      } yield assertTrue(none == Right(None)) && refusedWith(two, "invalid_request")
    }.provide(service())
  )

  private val assertions = suite("private_key_jwt")(
    test("aud = issuer (RFC 10070), once per jti") {
      val a = assertion()
      for {
        ok    <- authenticate(None, jwtForm(a))
        again <- authenticate(None, jwtForm(a))
      } yield assertTrue(ok == Right(Some(AuthenticatedClient(jwtClient, ClientAuthMethod.PrivateKeyJwt)))) &&
        refusedWith(again, "invalid_client")
    }.provide(service()),
    test("no typ or JWT is accepted, as older clients send") {
      ZIO
        .foreach(List(None, Some("JWT")))(t => authenticate(None, jwtForm(assertion(typ = t))))
        .map(all => assertTrue(all.forall(_.exists(_.isDefined))))
    }.provide(service()),
    test("bad assertions are refused") {
      val bad = List(
        assertion(aud = aTokenEndpoint),
        assertion(sub = "someone"),
        assertion(iss = clientId, sub = clientId),
        assertion(typ = Some("at+jwt"))
      )
      for {
        refused  <- ZIO.foreach(bad)(a => authenticate(None, jwtForm(a)))
        mismatch <- authenticate(None, jwtForm(assertion(), "client_id" -> "x"))
      } yield refused.map(refusedWith(_, "invalid_client")).reduce(_ && _) && refusedWith(mismatch, "invalid_request")
    }.provide(service()),
    test("the token endpoint as aud, if configured") {
      authenticate(None, jwtForm(assertion(aud = aTokenEndpoint))).map(r => assertTrue(r.exists(_.isDefined)))
    }.provide(service(config.copy(acceptTokenEndpointAudience = true))),
    test("keys that cannot be fetched are this AS's problem: 503, not invalid_client") {
      authenticate(None, jwtForm(assertion())).map { r =>
        refusedWith(r, "temporarily_unavailable") &&
        assertTrue(r.left.exists(e => e.status == 503 && e.retryAfter.isDefined))
      }
    }.provide(service(jwtKeys = remote)),
    test("a key the resolver does not know yet is found by refreshing once") {
      authenticate(None, jwtForm(assertion())).map(r => assertTrue(r.exists(_.isDefined)))
    }.provide(service(jwtKeys = remote, resolver = rotated))
  )

  /** Serves old keys until it is refreshed. */
  private def rotated: ZLayer[Any, Nothing, KeyResolutionService] = ZLayer {
    Ref.make(jwks(ecKey("old"))).map { current =>
      new KeyResolutionService {
        def keysFor(source: KeySource) = current.get
        def refresh(source: KeySource) = current.updateAndGet(_ => jwks(jwtKey))
      }
    }
  }

  private val methods = suite("methods")(
    test("lists the configured methods, in the enum's order") {
      ZIO
        .serviceWith[ClientAuthenticationService](_.methods)
        .map(found => assertTrue(found == ClientAuthMethod.values.toList))
    }.provide(service()),
    test("a method the config does not accept is refused, even for a client registered for it") {
      for {
        found   <- ZIO.serviceWith[ClientAuthenticationService](_.methods)
        refused <- authenticate(None, jwtForm(assertion()))
      } yield assertTrue(
        found == List(ClientAuthMethod.SecretBasic),
        refused.left.exists(_.error == OAuthErrorCode.InvalidClient)
      )
    }.provide(service(config.copy(methods = Set(ClientAuthMethod.SecretBasic)))),
    test("an AS that authenticates no client refuses credentials rather than ignoring them") {
      for {
        sent <- authenticate(basic, TokenRequestForm.of())
        none <- authenticate(None, TokenRequestForm.of())
      } yield refusedWith(sent, "invalid_client") && assertTrue(none == Right(None))
    }.provide(ClientAuthenticationService.noneLayer),
    test("two clients with one id are refused") {
      val twice = List.fill(2)(RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)))
      assertTrue(InMemoryClientRepository(twice).left.exists(_.contains(clientId)))
    }
  )

  // The assertions are made with the system's time.
  def spec: Spec[Any, Any] =
    suite("RegisteredClientAuthenticationService")(secrets, assertions, methods) @@ TestAspect.withLiveClock
}
