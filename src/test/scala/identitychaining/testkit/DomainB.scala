package identitychaining.testkit

import cats.effect.IO
import cats.syntax.all.*
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.IdentityChaining
import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.redemption.*
import identitychaining.testkit.TestValues.*

/** The AS of domain B, wired as in production, trusting domain A and with `client-a` registered. */
object DomainB {

  val redemptionConfig: RedemptionConfig = RedemptionConfig(bIssuer, bTokenEndpoint)

  val trustedA: TrustedDomain =
    TrustedDomain(domainA, aIssuer, KeySource.Static(jwks(aKey)), copyClaims = Set(ExtraClaimName("email")))

  def redemptionEndpoint(
      config: RedemptionConfig = redemptionConfig,
      domains: List[TrustedDomain] = List(trustedA),
      subjects: SubjectMapper[IO] = SubjectMapper.namespaced[IO],
      keys: KeyResolver[IO] = KeyResolver.static[IO]
  ): IO[RedemptionEndpoint[IO]] =
    (clientsAt(bIssuer, bTokenEndpoint), ReplayGuard.inMemory[IO]).mapN { (clients, replay) =>
      (
        new RedemptionEndpoint[IO](
          config,
          clients,
          new GrantValidator[IO](config, valid(TrustedDomains.of(domains)), keys, replay),
          subjects,
          AccessPolicy.domainLimits[IO],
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

  def redeemForm(assertion: String, extra: (String, String)*): Form =
    Form.of((List("grant_type" -> IdentityChaining.JwtBearerGrantType, "assertion" -> assertion) ++ extra)*)
}
