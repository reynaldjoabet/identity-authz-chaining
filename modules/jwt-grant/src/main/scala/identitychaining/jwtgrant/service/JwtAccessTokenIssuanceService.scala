package identitychaining.jwtgrant.service

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import java.util.{Date, UUID}

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.service.JwtService
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{GrantedAccess, IssuedAccessToken, ValidatedJwtAuthorizationGrant}

/** JWT access tokens in the form of RFC 9068: `typ` `at+jwt`, `iss`, `sub` (the local subject), `aud` (the resource, or
  * the config's default), `iat`, `exp`, `jti`, `client_id` of the authenticated client, `scope`, and the claims the
  * policy copied from the grant.
  */
final class JwtAccessTokenIssuanceService[F[_]: Sync](config: JwtAuthorizationGrantConfig, key: SigningKey)
    extends AccessTokenIssuanceService[F] {

  private val typ = new JOSEObjectType("at+jwt")

  /** For resource servers that verify the tokens. */
  def publicJwks: JWKSet = new JWKSet(key.publicJwk)

  def issue(
      grant: ValidatedJwtAuthorizationGrant,
      access: GrantedAccess,
      client: Option[AuthenticatedClient]
  ): F[IssuedAccessToken] =
    Clock[F].realTimeInstant.flatMap { now =>
      val exp = now.plusMillis(config.accessTokenTtl.toMillis)
      Sync[F].delay {
        val base     = access.claims.foldLeft(new JWTClaimsSet.Builder()) { case (b, (k, v)) => b.claim(k, v) }
        val scoped   = access.scope.fold(base)(s => base.claim("scope", Scope.render(s)))
        val withAud  = access.resource.orElse(config.defaultAudience).fold(scoped)(a => scoped.audience(a))
        val withClnt = client.fold(withAud)(c => withAud.claim("client_id", c.id))
        val claims   = withClnt
          .issuer(config.issuer)
          .subject(access.subject)
          .issueTime(Date.from(now))
          .expirationTime(Date.from(exp))
          .jwtID(UUID.randomUUID().toString)
          .build()
        IssuedAccessToken(
          IssuedToken.signed(JwtService.sign(key, typ, claims)),
          config.accessTokenTtl.toSeconds.max(1L)
        )
      }
    }
}
