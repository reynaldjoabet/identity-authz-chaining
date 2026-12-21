package identitychaining.tokenexchange.service

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.service.JwtService
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.{JwtAuthorizationGrant, TargetDomain, TranscribedClaims}

/** Signs the JWT authorization grant (RFC 10092 section 2.3.3).
  *
  * Claims: `iss` (this AS), `sub`, a single `aud` naming B's AS, `iat`, `exp`, a fresh `jti` so B's AS can refuse a
  * second use (section 5.5), `scope` if there is one, `client_id` of the requesting client (RFC 8693 section 4.3), and
  * the transcribed claims.
  */
final class JwtAuthorizationGrantIssuanceService[F[_]: Sync](config: TokenExchangeConfig, key: SigningKey) {

  /** For B's AS, which verifies the grants: serve it at the `jwks_uri` of this AS's metadata. */
  def publicJwks: JWKSet = new JWKSet(key.publicJwk)

  def issue(
      content: TranscribedClaims,
      target: TargetDomain,
      client: Option[ClientId],
      subjectExpiresAt: Option[Instant]
  ): F[JwtAuthorizationGrant] =
    Clock[F].realTimeInstant.flatMap { now =>
      val byLifetime = now.plusMillis(config.grantLifetime.toMillis)
      val exp        = subjectExpiresAt.filter(_.isBefore(byLifetime)).filter(_.isAfter(now)).getOrElse(byLifetime)
      Sync[F].delay {
        val builder = content.claims.foldLeft(new JWTClaimsSet.Builder()) { case (b, (name, value)) =>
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
}
