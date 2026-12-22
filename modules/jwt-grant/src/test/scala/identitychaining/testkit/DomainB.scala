package identitychaining.testkit

import cats.effect.IO
import cats.syntax.all.*
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.domain.oauth.{GrantType, TokenRequestForm}
import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.core.service.KeyResolutionService
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.persistence.InMemoryTrustedDomainRepository
import identitychaining.jwtgrant.service.{
  AccessTokenService,
  AuthorizationPolicyService,
  JwtAccessTokenIssuanceService,
  JwtAuthorizationGrantValidationService,
  SubjectTranscriptionService
}
import identitychaining.testkit.ServerTestValues.*
import identitychaining.testkit.TestValues.*

/** The AS of domain B, wired as in production, trusting domain A and with `client-a` registered. */
object DomainB {

  val jwtAuthorizationGrantConfig: JwtAuthorizationGrantConfig = JwtAuthorizationGrantConfig(bIssuer, bTokenEndpoint)

  val trustedA: TrustedDomain =
    TrustedDomain(domainA, aIssuer, KeySource.Static(jwks(aKey)), copyClaims = Set(ExtraClaimName("email")))

  def accessTokenService(
      config: JwtAuthorizationGrantConfig = jwtAuthorizationGrantConfig,
      domains: List[TrustedDomain] = List(trustedA),
      subjects: SubjectTranscriptionService[IO] = SubjectTranscriptionService.namespaced[IO],
      keys: KeyResolutionService[IO] = StaticKeyResolutionService[IO]()
  ): IO[AccessTokenService[IO]] =
    (clientsAt(bIssuer, bTokenEndpoint), InMemoryReplayProtectionService.make[IO]).mapN { (clients, replay) =>
      (
        AccessTokenService[IO](
          config,
          clients,
          JwtAuthorizationGrantValidationService[IO](
            config,
            valid(InMemoryTrustedDomainRepository[IO](domains)),
            keys,
            replay
          ),
          subjects,
          AuthorizationPolicyService.domainLimits[IO],
          JwtAccessTokenIssuanceService[IO](config, signingKey(bKey))
        )
      )
    }

  /** A valid grant's claims, to tweak in negative tests. */
  def grantClaims(now: Instant = Instant.now()): JWTClaimsSet.Builder =
    JWTClaimsSet
      .Builder()
      .issuer(aIssuer)
      .subject(user)
      .audience(bIssuer)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(now.plusSeconds(60)))
      .jwtID(UUID.randomUUID().toString)

  def grant(claims: JWTClaimsSet = grantClaims().build(), key: ECKey = aKey, typ: Option[String] = None): String =
    sign(key, typ, claims)

  /** For B's API, unless `extra` names another `resource`. */
  def jwtBearerForm(assertion: String, extra: (String, String)*): TokenRequestForm = {
    val resource = if (extra.exists(_._1 == "resource")) Nil else List("resource" -> (bApi: String))
    TokenRequestForm.of(
      (List("grant_type" -> GrantType.JwtBearer.value, "assertion" -> assertion) ++ resource ++ extra)*
    )
  }
}
