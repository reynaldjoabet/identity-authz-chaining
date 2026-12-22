package identitychaining.zio.tokenexchange.service

import com.nimbusds.jose.jwk.JWKSet
import java.time.Instant
import zio.{Clock, UIO, URLayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.{JwtAuthorizationGrant, TargetDomain, TranscribedClaims}
import identitychaining.tokenexchange.service.JwtAuthorizationGrantSigner

/** Signs the JWT authorization grant (RFC 10092 section 2.3.3).
  *
  * Claims: `iss` (this AS), `sub`, a single `aud` naming B's AS, `iat`, `exp`, a fresh `jti` so B's AS can refuse a
  * second use (section 5.5), `scope` if there is one, `client_id` of the requesting client (RFC 8693 section 4.3), and
  * the transcribed claims.
  */
final class JwtAuthorizationGrantIssuanceService(config: TokenExchangeConfig, key: SigningKey) {

  private val signer = JwtAuthorizationGrantSigner(config, key)

  /** For B's AS, which verifies the grants: serve it at the `jwks_uri` of this AS's metadata. */
  def publicJwks: JWKSet = signer.publicJwks

  def issue(
      content: TranscribedClaims,
      target: TargetDomain,
      client: Option[ClientId],
      subjectExpiresAt: Option[Instant]
  ): UIO[JwtAuthorizationGrant] =
    Clock.instant.flatMap(now => ZIO.succeed(signer.sign(content, target, client, subjectExpiresAt, now)))
}

object JwtAuthorizationGrantIssuanceService {
  val layer: URLayer[TokenExchangeConfig & SigningKey, JwtAuthorizationGrantIssuanceService] =
    ZLayer.derive[JwtAuthorizationGrantIssuanceService]
}
