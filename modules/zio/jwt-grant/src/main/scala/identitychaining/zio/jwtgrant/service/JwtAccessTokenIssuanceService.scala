package identitychaining.zio.jwtgrant.service

import com.nimbusds.jose.jwk.JWKSet
import zio.{Clock, UIO, URLayer, ZIO, ZLayer}

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{GrantedAccess, IssuedAccessToken, ValidatedJwtAuthorizationGrant}
import identitychaining.jwtgrant.service.AccessTokenSigner

/** JWT access tokens in the form of RFC 9068: `typ` `at+jwt`, `iss`, `sub` (the local subject), `aud` (the resource),
  * `iat`, `exp`, `jti`, `client_id` of the authenticated client, `scope`, and the claims the policy copied from the
  * grant.
  */
final class JwtAccessTokenIssuanceService(config: JwtAuthorizationGrantConfig, key: SigningKey)
    extends AccessTokenIssuanceService {

  private val signer = AccessTokenSigner(config, key)

  /** For resource servers that verify the tokens. */
  def publicJwks: JWKSet = signer.publicJwks

  def issue(
      grant: ValidatedJwtAuthorizationGrant,
      access: GrantedAccess,
      client: Option[AuthenticatedClient]
  ): UIO[IssuedAccessToken] =
    Clock.instant.flatMap(now => ZIO.succeed(signer.sign(access, client, now)))
}

object JwtAccessTokenIssuanceService {
  val layer: URLayer[JwtAuthorizationGrantConfig & SigningKey, AccessTokenIssuanceService] =
    ZLayer.derive[JwtAccessTokenIssuanceService]
}
