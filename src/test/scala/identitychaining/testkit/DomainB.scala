package identitychaining.testkit

import cats.effect.IO
import cats.syntax.all.*
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.jwt.ReplayGuard
import identitychaining.jwtgrant.*
import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.repository.{TrustedDomain, TrustedDomainRepository}
import identitychaining.testkit.TestValues.*

/** The AS of domain B, wired as in production, trusting domain A and with `client-a` registered. */
object DomainB {

  val jwtAuthorizationGrantConfig: JwtAuthorizationGrantConfig = JwtAuthorizationGrantConfig(bIssuer, bTokenEndpoint)

  val trustedA: TrustedDomain =
    TrustedDomain(domainA, aIssuer, KeySource.Static(jwks(aKey)), copyClaims = Set(ExtraClaimName("email")))

  def jwtAuthorizationGrantEndpoint(
      config: JwtAuthorizationGrantConfig = jwtAuthorizationGrantConfig,
      domains: List[TrustedDomain] = List(trustedA),
      subjects: SubjectTranscription[IO] = SubjectTranscription.namespaced[IO],
      keys: KeyResolver[IO] = KeyResolver.static[IO]
  ): IO[JwtAuthorizationGrantEndpoint[IO]] =
    (clientsAt(bIssuer, bTokenEndpoint), ReplayGuard.inMemory[IO]).mapN { (clients, replay) =>
      (
        new JwtAuthorizationGrantEndpoint[IO](
          config,
          clients,
          new JwtAuthorizationGrantValidator[IO](
            config,
            valid(TrustedDomainRepository.inMemory[IO](domains)),
            keys,
            replay
          ),
          subjects,
          AuthorizationPolicy.domainLimits[IO],
          new JwtAccessTokenIssuer[IO](config, signingKey(bKey))
        )
      )
    }

  /** A valid grant's claims, to tweak in negative tests. */
  def grantClaims(now: Instant = Instant.now()): JWTClaimsSet.Builder =
    new JWTClaimsSet.Builder()
      .issuer(aIssuer)
      .subject(user)
      .audience(bIssuer)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(now.plusSeconds(60)))
      .jwtID(UUID.randomUUID().toString)

  def grant(claims: JWTClaimsSet = grantClaims().build(), key: ECKey = aKey, typ: Option[String] = None): String =
    sign(key, typ, claims)

  def jwtBearerForm(assertion: String, extra: (String, String)*): TokenRequestForm =
    TokenRequestForm.of((List("grant_type" -> GrantType.JwtBearer.value, "assertion" -> assertion) ++ extra)*)
}
