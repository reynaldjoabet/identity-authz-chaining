package identitychaining.testkit

import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.domain.oauth.{GrantType, TokenRequestForm}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.testkit.TestValues.*

/** The AS of domain B, trusting domain A: its settings, and the grants and requests a test sends it. */
object DomainB {

  val jwtAuthorizationGrantConfig: JwtAuthorizationGrantConfig = JwtAuthorizationGrantConfig(bIssuer, bTokenEndpoint)

  val trustedA: TrustedDomain =
    TrustedDomain(domainA, aIssuer, KeySource.Static(jwks(aKey)), copyClaims = Set(ExtraClaimName("email")))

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
