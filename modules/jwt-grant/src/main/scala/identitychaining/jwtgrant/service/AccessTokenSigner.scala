package identitychaining.jwtgrant.service

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.service.JwtService
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{GrantedAccess, IssuedAccessToken}

/** Builds and signs RFC 9068 access tokens, for the `JwtAccessTokenIssuanceService` of each effect library. */
private[identitychaining] final class AccessTokenSigner(config: JwtAuthorizationGrantConfig, key: SigningKey) {

  private val typ = JOSEObjectType("at+jwt")

  def publicJwks: JWKSet = JWKSet(key.publicJwk)

  /** Not a pure function: every call makes a new `jti`. */
  def sign(access: GrantedAccess, client: Option[AuthenticatedClient], now: Instant): IssuedAccessToken = {
    val base     = access.claims.foldLeft(JWTClaimsSet.Builder()) { case (b, (k, v)) => b.claim(k, v) }
    val scoped   = access.scope.fold(base)(s => base.claim("scope", Scope.render(s)))
    val withClnt = client.fold(scoped)(c => scoped.claim("client_id", c.id))
    val claims   = withClnt
      .issuer(config.issuer)
      .subject(access.subject)
      .audience(access.resource)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(now.plusMillis(config.accessTokenTtl.toMillis)))
      .jwtID(UUID.randomUUID().toString)
      .build()
    IssuedAccessToken(
      IssuedToken.signed(JwtService.sign(key, typ, claims)),
      config.accessTokenTtl.toSeconds.max(1L)
    )
  }
}
