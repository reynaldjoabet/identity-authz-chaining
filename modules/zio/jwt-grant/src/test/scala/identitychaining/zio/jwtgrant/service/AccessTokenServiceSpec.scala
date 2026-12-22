package identitychaining.zio.jwtgrant.service

import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.Date
import scala.jdk.CollectionConverters.*
import zio.test.{Spec, TestAspect, ZIOSpecDefault, assertTrue}
import zio.{UIO, ZIO, ZLayer}

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.{ExpectedJwtType, SigningKey}
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.TestValues.*
import identitychaining.zio.clientauth.persistence.InMemoryClientRepository
import identitychaining.zio.clientauth.service.RegisteredClientAuthenticationService
import identitychaining.zio.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.zio.jwtgrant.persistence.InMemoryTrustedDomainRepository
import identitychaining.zio.testkit.ZioDomainB.*
import identitychaining.zio.testkit.ZioResults.*

object AccessTokenServiceSpec extends ZIOSpecDefault {

  private type Result = Either[OAuthError, AccessTokenResponse]

  private def request(
      form: TokenRequestForm,
      creds: Option[BasicCredentials] = basic,
      service: UIO[AccessTokenService] = accessTokenService()
  ): UIO[Result] = service.flatMap(_.handle(creds, form).either)

  private def tokenOf(result: Result): JWTClaimsSet =
    claimsOf(result.fold(e => throw AssertionError(e.toString), _.accessToken.value))._2

  private def without(assertion: String): TokenRequestForm =
    TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value, "assertion" -> assertion)

  private val tokens = suite("the access token")(
    test("follows RFC 9068, with no refresh token (section 2.4.3)") {
      val g = grant(grantClaims().claim("scope", "read write").claim("email", "johndoe@a.example").build())
      request(jwtBearerForm(g)).map { result =>
        val claims = tokenOf(result)
        val header = claimsOf(result.fold(_ => "", _.accessToken.value))._1
        assertTrue(
          result.exists(r => (r.tokenType: String) == "Bearer"),
          header.getType.getType == "at+jwt",
          claims.getIssuer == bIssuer,
          claims.getSubject == "a/johndoe@a.example",
          claims.getAudience.asScala.toList == List(bApi),
          claims.getStringClaim("client_id") == clientId,
          claims.getStringClaim("scope") == "read write",
          claims.getStringClaim("email") == "johndoe@a.example"
        )
      }
    },
    test("goes to a subject this domain knows, or to nobody (section 2.4.2: MUST deny)") {
      val known = SubjectTranscriptionService.fromTable(Map((domainA, Subject("someone@a.example")) -> Subject("x")))
      val table = SubjectTranscriptionService.fromTable(Map((domainA, user) -> Subject("doe.john@b.example")))
      for {
        unknown <- request(jwtBearerForm(grant()), service = accessTokenService(subjects = known))
        mapped  <- request(jwtBearerForm(grant()), service = accessTokenService(subjects = table))
      } yield refusedWith(unknown, "invalid_grant") && assertTrue(tokenOf(mapped).getSubject == "doe.john@b.example")
    }
  )

  private val grants = suite("the grant")(
    test("may have the token endpoint as aud (RFC 7523 section 3)") {
      request(jwtBearerForm(grant(grantClaims().audience(bTokenEndpoint).build()))).map(r => assertTrue(r.isRight))
    },
    test("is accepted once (section 5.5), also when used many times at once") {
      val form = jwtBearerForm(grant())
      for {
        service <- accessTokenService()
        all     <- ZIO.foreachPar(List.fill(20)(()))(_ => service.handle(basic, form).either)
        refused = all.filter(_.isLeft)
      } yield assertTrue(all.count(_.isRight) == 1) &&
        refused.map(refusedWith(_, "invalid_grant", "already used")).reduce(_ && _)
    },
    test("that fails an RFC 7523 section 3 check is invalid_grant") {
      val now = Instant.now()
      val bad = List(
        "untrusted issuer" -> grant(grantClaims().issuer(bIssuer).build()),
        "no issuer"        -> grant(grantClaims().issuer(null).build()),
        "other audience"   -> grant(grantClaims().audience("https://as.c.example/").build()),
        "two audiences"    -> grant(
          grantClaims().audience(List[String](bIssuer, "https://as.c.example/").asJava).build()
        ),
        "no sub"            -> grant(grantClaims().subject(null).build()),
        "no exp"            -> grant(grantClaims().expirationTime(null).build()),
        "expired"           -> grant(grantClaims(now.minusSeconds(600)).build()),
        "no iat"            -> grant(grantClaims().issueTime(null).build()),
        "no jti"            -> grant(grantClaims().jwtID(null).build()),
        "too long"          -> grant(grantClaims().expirationTime(Date.from(now.plusSeconds(3600))).build()),
        "nbf in the future" -> grant(grantClaims().notBeforeTime(Date.from(now.plusSeconds(600))).build()),
        "other key"         -> grant(key = strangerKey),
        "access token typ"  -> grant(typ = Some("at+jwt")),
        "WAG typ"           -> grant(typ = Some("oauth-wag+jwt")),
        "not a JWT"         -> "not-a-jwt"
      )
      ZIO.foreach(bad)((name, g) => request(jwtBearerForm(g)).map(name -> _)).map { results =>
        val accepted =
          results.collect { case (name, r) if !r.left.exists(e => (e.error: String) == "invalid_grant") => name }
        assertTrue(accepted == Nil)
      }
    },
    test("of a domain can need an explicit typ") {
      val typed   = trustedA.copy(expectedType = ExpectedJwtType.Explicit("example-chain+jwt"))
      val service = accessTokenService(domains = List(typed))
      for {
        ok      <- request(jwtBearerForm(grant(typ = Some("application/EXAMPLE-chain+jwt"))), service = service)
        untyped <- request(jwtBearerForm(grant()), service = service)
      } yield assertTrue(ok.isRight) && refusedWith(untyped, "invalid_grant")
    },
    test("whose keys cannot be fetched gets 503 with Retry-After, not invalid_grant") {
      val remote = trustedA.copy(keys = KeySource.Remote(RemoteKeyLocation.FromMetadata(aIssuer)))
      request(jwtBearerForm(grant()), service = accessTokenService(domains = List(remote))).map { r =>
        refusedWith(r, "temporarily_unavailable") &&
        assertTrue(r.left.exists(e => e.status == 503 && e.retryAfter.isDefined))
      }
    }
  )

  private val scope = suite("scope")(
    test("is narrowed by the grant, the domain and the request") {
      val service = accessTokenService(domains = List(trustedA.copy(scopes = Some(scopes("read", "admin")))))
      def g       = grant(grantClaims().claim("scope", "read write").build())
      for {
        all   <- request(jwtBearerForm(g), service = service)
        asked <- request(jwtBearerForm(g, "scope" -> "read write"), service = service)
        none  <- request(jwtBearerForm(g, "scope" -> "admin"), service = service)
      } yield assertTrue(
        all.exists(_.scope == Some(scopes("read"))),
        asked.exists(_.scope == Some(scopes("read")))
      ) && refusedWith(none, "invalid_scope")
    },
    test("nobody granted is refused") {
      for {
        asked <- request(jwtBearerForm(grant(), "scope" -> "admin"))
        none  <- request(jwtBearerForm(grant()))
      } yield refusedWith(asked, "invalid_scope") && assertTrue(Option(tokenOf(none).getClaim("scope")).isEmpty)
    },
    test("without one in the grant, is limited by the domain's") {
      val service = accessTokenService(domains = List(trustedA.copy(scopes = Some(scopes("read")))))
      for {
        some <- request(jwtBearerForm(grant(), "scope" -> "read admin"), service = service)
        none <- request(jwtBearerForm(grant(), "scope" -> "admin"), service = service)
      } yield assertTrue(some.exists(_.scope == Some(scopes("read")))) && refusedWith(none, "invalid_scope")
    }
  )

  private val resource = suite("resource")(
    test("is required, and a request without it does not use up the grant (RFC 9068 requires aud)") {
      val g = grant()
      for {
        service <- accessTokenService()
        refused <- service.handle(basic, without(g)).either
        retried <- service.handle(basic, jwtBearerForm(g)).either
      } yield refusedWith(refused, "invalid_target") && assertTrue(retried.isRight)
    },
    test("defaults to defaultAudience, within the domain's resources") {
      val config    = jwtAuthorizationGrantConfig.copy(defaultAudience = Some(bApi))
      val elsewhere = trustedA.copy(resources = Some(Set(bAsResource)))
      for {
        ok      <- request(without(grant()), service = accessTokenService(config))
        refused <- request(without(grant()), service = accessTokenService(config, List(elsewhere)))
      } yield assertTrue(tokenOf(ok).getAudience.asScala.toList == List(bApi)) && refusedWith(refused, "invalid_target")
    },
    test("must be one of the domain's, if it lists any") {
      val service = accessTokenService(domains = List(trustedA.copy(resources = Some(Set(bApi)))))
      for {
        ok      <- request(jwtBearerForm(grant()), service = service)
        refused <- request(jwtBearerForm(grant(), "resource" -> "https://admin.b.example/"), service = service)
      } yield assertTrue(ok.isRight) && refusedWith(refused, "invalid_target")
    }
  )

  private val requests = suite("request")(
    test("the client must authenticate unless the config says otherwise") {
      val optional = accessTokenService(jwtAuthorizationGrantConfig.copy(requireClientAuthentication = false))
      for {
        required <- request(jwtBearerForm(grant()), None)
        allowed  <- request(jwtBearerForm(grant()), None, optional)
      } yield refusedWith(required, "invalid_client") && assertTrue(allowed.isRight)
    },
    test("a missing or repeated parameter is refused") {
      for {
        missing <- request(TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value))
        twice   <- request(jwtBearerForm(grant(), "scope" -> "read", "scope" -> "write"))
      } yield refusedWith(missing, "invalid_request") && refusedWith(twice, "invalid_request")
    },
    test("an issuer trusted twice is refused") {
      assertTrue(InMemoryTrustedDomainRepository(List(trustedA, trustedA.copy(id = DomainId("a2")))).isLeft)
    }
  )

  private val layers = test("the layers wire the same service") {
    ZIO.serviceWithZIO[AccessTokenService](_.handle(basic, jwtBearerForm(grant()))).as(assertTrue(true))
  }.provide(
    AccessTokenService.layer,
    RegisteredClientAuthenticationService.layer,
    InMemoryClientRepository.layer(
      List(RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)))
    ),
    JwtAuthorizationGrantValidationService.layer,
    InMemoryTrustedDomainRepository.layer(List(trustedA)),
    SubjectTranscriptionService.namespacedLayer,
    AuthorizationPolicyService.domainLimitsLayer,
    JwtAccessTokenIssuanceService.layer,
    StaticKeyResolutionService.layer,
    InMemoryReplayProtectionService.layer,
    ZLayer.succeed(ClientAuthenticationConfig(bIssuer, bTokenEndpoint)),
    ZLayer.succeed[JwtAuthorizationGrantConfig](jwtAuthorizationGrantConfig),
    ZLayer.succeed[SigningKey](signingKey(bKey))
  )

  // The grants are made with the system's time.
  def spec: Spec[Any, Any] =
    suite("AccessTokenService")(tokens, grants, scope, resource, requests, layers) @@ TestAspect.withLiveClock
}
