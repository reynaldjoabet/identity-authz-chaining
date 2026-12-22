package identitychaining.tokenexchange.service

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.{JwtAuthorizationGrant, TargetDomain, TranscribedClaims}

/** Signs the JWT authorization grant (RFC 10092 section 2.3.3).
  *
  * Claims: `iss` (this AS), `sub`, a single `aud` naming B's AS, `iat`, `exp`, a fresh `jti` so B's AS can refuse a
  * second use (section 5.5), `scope` if there is one, `client_id` of the requesting client (RFC 8693 section 4.3), and
  * the transcribed claims.
  */
final class JwtAuthorizationGrantIssuanceService[F[_]: Sync](config: TokenExchangeConfig, key: SigningKey) {

  private val signer = JwtAuthorizationGrantSigner(config, key)

  /** For B's AS, which verifies the grants: serve it at the `jwks_uri` of this AS's metadata. */
  def publicJwks: JWKSet = signer.publicJwks

  def issue(
      content: TranscribedClaims,
      target: TargetDomain,
      client: Option[ClientId],
      subjectExpiresAt: Option[Instant]
  ): F[JwtAuthorizationGrant] =
    Clock[F].realTimeInstant.flatMap { now =>
      Sync[F].delay(signer.sign(content, target, client, subjectExpiresAt, now))
    }
}
