package identitychaining.tokenexchange.service

import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.service.JwtService
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.{JwtAuthorizationGrant, TargetDomain, TranscribedClaims}

/** Builds and signs the grant, for the `JwtAuthorizationGrantIssuanceService` of each effect library. */
private[identitychaining] final class JwtAuthorizationGrantSigner(config: TokenExchangeConfig, key: SigningKey) {

  def publicJwks: JWKSet = JWKSet(key.publicJwk)

  /** Not a pure function: every call makes a new `jti`. */
  def sign(
      content: TranscribedClaims,
      target: TargetDomain,
      client: Option[ClientId],
      subjectExpiresAt: Option[Instant],
      now: Instant
  ): JwtAuthorizationGrant = {
    val byLifetime = now.plusMillis(config.grantLifetime.toMillis)
    val exp        = subjectExpiresAt.filter(_.isBefore(byLifetime)).filter(_.isAfter(now)).getOrElse(byLifetime)
    val builder    = content.claims.foldLeft(JWTClaimsSet.Builder()) { case (b, (name, value)) =>
      b.claim(name, value)
    }
    val withScope = content.scope.fold(builder)(s => builder.claim("scope", Scope.render(s)))
    val claims    = client
      .fold(withScope)(c => withScope.claim("client_id", c))
      .issuer(config.issuer)
      .subject(content.subject)
      .audience(target.audienceValue)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(exp))
      .jwtID(UUID.randomUUID().toString)
      .build()
    JwtAuthorizationGrant(
      Assertion.signed(JwtService.sign(key, config.grantType.headerValue, claims)),
      math.max(1L, (exp.toEpochMilli - now.toEpochMilli) / 1000)
    )
  }
}
