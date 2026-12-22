package identitychaining.zio.tokenexchange.service

import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import scala.jdk.CollectionConverters.*
import zio.test.{Spec, TestAspect, ZIOSpecDefault, assertTrue}
import zio.{UIO, ZIO, ZLayer}

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.core.domain.tokenexchange.TokenExchangeResponse
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.TestValues.*
import identitychaining.tokenexchange.config.{SelfIssuedAccessTokenConfig, TokenExchangeConfig}
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain, TranscribedClaims}
import identitychaining.zio.clientauth.persistence.InMemoryClientRepository
import identitychaining.zio.clientauth.service.RegisteredClientAuthenticationService
import identitychaining.zio.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.zio.testkit.ZioDomainA.*
import identitychaining.zio.testkit.ZioResults.*
import identitychaining.zio.tokenexchange.persistence.InMemoryTargetDomainRepository

object TokenExchangeServiceSpec extends ZIOSpecDefault {

  private type Result = Either[OAuthError, TokenExchangeResponse]

  private def exchange(
      form: TokenRequestForm,
      creds: Option[BasicCredentials] = basic,
      service: UIO[TokenExchangeService] = tokenExchangeService()
  ): UIO[Result] = service.flatMap(_.handle(creds, form).either)

  private def forB(token: SubjectToken = accessToken(), extra: List[(String, String)] = Nil): TokenRequestForm =
    tokenExchangeForm(token, (("resource" -> (bAsResource: String)) :: extra)*)

  private def withTargets(targets: TargetDomain*): UIO[TokenExchangeService] =
    tokenExchangeService(targets = targets.toList)

  private def grantOf(result: Result): JWTClaimsSet =
    claimsOf(result.fold(e => throw AssertionError(e.toString), _.jwtAuthorizationGrant.value))._2

  private def scopeOf(result: Result): Option[String] = Option(grantOf(result).getStringClaim("scope"))

  private val grants = suite("the grant")(
    test("is a JWT for B's AS, as in RFC 10092 section 2.3.3") {
      exchange(forB()).map { result =>
        val claims = grantOf(result)
        val header = claimsOf(result.fold(_ => "", _.jwtAuthorizationGrant.value))._1
        assertTrue(
          result.exists(_.expiresIn == Some(60L)),
          header.getType.getType == "JWT",
          header.getKeyID == "2813308004",
          claims.getIssuer == aIssuer,
          claims.getSubject == user,
          claims.getAudience.asScala.toList == List(bIssuer),
          claims.getExpirationTime.getTime - claims.getIssueTime.getTime == 60000L,
          claims.getJWTID.nonEmpty,
          claims.getStringClaim("client_id") == clientId,
          claims.getStringClaim("scope") == "read write",
          // Only the target's forwardClaims are copied (data minimization, section 2.5).
          claims.getStringClaim("email") == "johndoe@a.example",
          Option(claims.getClaim("employee_number")).isEmpty
        )
      }
    },
    test("can name B's token endpoint as aud instead of its issuer") {
      val target = targetB.copy(audience = GrantAudience.TokenEndpoint(bTokenEndpoint))
      exchange(forB(), service = withTargets(target))
        .map(r => assertTrue(grantOf(r).getAudience.asScala.toList == List(bTokenEndpoint)))
    },
    test("does not outlive the subject_token") {
      exchange(forB(accessToken(lifetimeSeconds = 20))).map(r => assertTrue(r.exists(_.expiresIn.exists(_ <= 20L))))
    }
  )

  private val scope = suite("scope")(
    test("is narrowed to what was asked for, and reported when it differs") {
      for {
        asked <- exchange(forB(extra = List("scope" -> "read")))
        wider <- exchange(forB(extra = List("scope" -> "read admin")))
        none  <- exchange(forB(extra = List("scope" -> "admin")))
      } yield assertTrue(
        scopeOf(asked) == Some("read"),
        asked.exists(_.scope.isEmpty),
        wider.exists(_.scope == Some(scopes("read")))
      ) && refusedWith(none, "invalid_scope")
    },
    test("is capped by the target's scopes") {
      exchange(forB(), service = withTargets(targetB.copy(scopes = Some(scopes("read")))))
        .map(r => assertTrue(scopeOf(r) == Some("read")))
    },
    test("nobody granted is refused") {
      val token = accessToken(scope = None)
      for {
        asked <- exchange(forB(token, List("scope" -> "admin")))
        none  <- exchange(forB(token))
      } yield refusedWith(asked, "invalid_scope") && assertTrue(scopeOf(none).isEmpty)
    }
  )

  private val client = suite("client")(
    test("must authenticate (section 5.1)") {
      for {
        none  <- exchange(forB(), None)
        wrong <- exchange(forB(), Some(BasicCredentials(clientId, "wrong")))
      } yield refusedWith(none, "invalid_client") && refusedWith(wrong, "invalid_client") &&
        assertTrue(none.left.exists(_.status == 401), wrong.left.exists(_.basicChallenge))
    },
    test("a public client is accepted if configured, by its client_id") {
      val public = tokenExchangeService(config = tokenExchangeConfig.copy(requireClientAuthentication = false))
      for {
        ok        <- exchange(forB(extra = List("client_id" -> clientId)), None, public)
        otherwise <- exchange(forB(), None, public)
      } yield assertTrue(ok.isRight) &&
        refusedWith(otherwise, "invalid_request", "subject_token was not issued to this client")
    },
    test("a target can be limited to some clients") {
      exchange(forB(), service = withTargets(targetB.copy(allowedClients = Some(Set(otherClient)))))
        .map(refusedWith(_, "invalid_target"))
    }
  )

  private val subjectToken = suite("subject_token")(
    test("issued to another client is refused (section 5.3)") {
      exchange(forB(accessToken(client = otherClient)))
        .map(refusedWith(_, "invalid_request", "subject_token was not issued to this client"))
    },
    test("that is invalid is invalid_request (RFC 8693 section 2.2.2)") {
      val bad = List(
        accessToken(now = Instant.now().minusSeconds(7200)),
        accessToken(key = strangerKey),
        accessToken(typ = "JWT"),
        accessToken(issuer = bIssuer),
        valid(SubjectToken.either("not-a-jwt"))
      )
      ZIO
        .foreach(bad)(t => exchange(forB(t)))
        .map(_.map(refusedWith(_, "invalid_request", "subject_token")).reduce(_ && _))
    }
  )

  private val target = suite("target")(
    test("can be named by audience, or by both") {
      for {
        byAudience <- exchange(tokenExchangeForm(accessToken(), "audience" -> "b.example"))
        byBoth     <- exchange(forB(extra = List("audience" -> "b.example")))
      } yield assertTrue(byAudience.isRight, byBoth.isRight)
    },
    test("must be a known target, named once") {
      val c = TargetDomain(DomainId("c"), bIssuer, audiences = Set(Audience("c.example")))
      for {
        missing <- exchange(tokenExchangeForm(accessToken()))
        unknown <- exchange(tokenExchangeForm(accessToken(), "resource" -> "https://as.c.example/"))
        differ  <- exchange(forB(extra = List("audience" -> "c.example")), service = withTargets(targetB, c))
        two     <- exchange(forB(extra = List("resource" -> "https://as.c.example/")))
      } yield List(missing, unknown, differ, two).map(refusedWith(_, "invalid_target")).reduce(_ && _)
    },
    test("errors point to errorUri") {
      val linked = tokenExchangeService(config = tokenExchangeConfig.copy(errorUri = Some(aJwksUri)))
      exchange(tokenExchangeForm(accessToken(), "resource" -> "https://as.c.example/"), service = linked)
        .map(r => assertTrue(r.left.exists(_.uri == Some(aJwksUri))))
    },
    test("configuration that is ambiguous is refused") {
      val clash = TargetDomain(DomainId("c"), bIssuer, resources = Set(bAsResource))
      assertTrue(
        InMemoryTargetDomainRepository(List(targetB, clash)).isLeft,
        InMemoryTargetDomainRepository(List(targetB, targetB)).isLeft,
        InMemoryTargetDomainRepository(List(TargetDomain(DomainId("c"), bIssuer))).isLeft
      )
    }
  )

  private val request = suite("request")(
    test("only a JWT can be requested, and actor_token is refused") {
      for {
        idJag <- exchange(forB(extra = List("requested_token_type" -> "urn:ietf:params:oauth:token-type:id-jag")))
        jwt   <- exchange(forB(extra = List("requested_token_type" -> TokenTypeId.Jwt)))
        actor <- exchange(forB(extra = List("actor_token" -> "x", "actor_token_type" -> TokenTypeId.AccessToken)))
        saml  <- exchange(
          TokenRequestForm.of(
            "grant_type"         -> GrantType.TokenExchange.value,
            "subject_token"      -> accessToken().value,
            "subject_token_type" -> "urn:ietf:params:oauth:token-type:saml2",
            "resource"           -> bAsResource
          )
        )
      } yield assertTrue(jwt.isRight) && List(idJag, actor, saml).map(refusedWith(_, "invalid_request")).reduce(_ && _)
    },
    test("the wrong grant_type is refused") {
      exchange(TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value))
        .map(refusedWith(_, "unsupported_grant_type"))
    }
  )

  private val transcription = suite("claims transcription")(
    test("can rename the subject but not widen the scope") {
      val rename: ClaimsTranscriptionService =
        (_, _, _, scope) => ZIO.succeed(TranscribedClaims(Subject("doe.john@b.example"), scope, Map.empty))
      val widen: ClaimsTranscriptionService =
        (s, _, _, _) => ZIO.succeed(TranscribedClaims(s.subject, Some(scopes("read", "admin")), Map.empty))
      for {
        renamed <- exchange(forB(), service = tokenExchangeService(transcription = rename))
        widened <- exchange(forB(), service = tokenExchangeService(transcription = widen))
      } yield assertTrue(grantOf(renamed).getSubject == "doe.john@b.example") && refusedWith(widened, "invalid_scope")
    },
    test("can refuse the user") {
      val refuse: ClaimsTranscriptionService = (_, _, _, _) => ZIO.fail("not this user")
      exchange(forB(), service = tokenExchangeService(transcription = refuse))
        .map(refusedWith(_, "invalid_target", "not this user"))
    }
  )

  private val layers = test("the layers wire the same service") {
    ZIO.serviceWithZIO[TokenExchangeService](_.handle(basic, forB())).as(assertTrue(true))
  }.provide(
    TokenExchangeService.layer,
    RegisteredClientAuthenticationService.layer,
    InMemoryClientRepository.layer(
      List(RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)))
    ),
    InMemoryTargetDomainRepository.layer(List(targetB)),
    SelfIssuedAccessTokenValidationService.layer,
    ClaimsTranscriptionService.forwardConfiguredLayer,
    JwtAuthorizationGrantIssuanceService.layer,
    StaticKeyResolutionService.layer,
    InMemoryReplayProtectionService.layer,
    ZLayer.succeed(ClientAuthenticationConfig(aIssuer, aTokenEndpoint)),
    ZLayer.succeed(SelfIssuedAccessTokenConfig(aIssuer, KeySource.Static(jwks(aKey)))),
    ZLayer.succeed[TokenExchangeConfig](tokenExchangeConfig),
    ZLayer.succeed[SigningKey](signingKey(aKey))
  )

  // The tokens are made with the system's time.
  def spec: Spec[Any, Any] = suite("TokenExchangeService")(
    grants,
    scope,
    client,
    subjectToken,
    target,
    request,
    transcription,
    layers
  ) @@ TestAspect.withLiveClock
}
