package identitychaining.jwtgrant.service

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{GrantedAccess, IssuedAccessToken, ValidatedJwtAuthorizationGrant}

/** JWT access tokens in the form of RFC 9068: `typ` `at+jwt`, `iss`, `sub` (the local subject), `aud` (the resource),
  * `iat`, `exp`, `jti`, `client_id` of the authenticated client, `scope`, and the claims the policy copied from the
  * grant.
  */
final class JwtAccessTokenIssuanceService[F[_]: Sync](config: JwtAuthorizationGrantConfig, key: SigningKey)
    extends AccessTokenIssuanceService[F] {

  private val signer = AccessTokenSigner(config, key)

  /** For resource servers that verify the tokens. */
  def publicJwks: JWKSet = signer.publicJwks

  def issue(
      grant: ValidatedJwtAuthorizationGrant,
      access: GrantedAccess,
      client: Option[AuthenticatedClient]
  ): F[IssuedAccessToken] =
    Clock[F].realTimeInstant.flatMap(now => Sync[F].delay(signer.sign(access, client, now)))
}
