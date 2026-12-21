package identitychaining.exchange

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.jwt.SigningKey
import identitychaining.model.*

/** A signed JWT grant and how many seconds it is valid. */
final case class IssuedGrant(token: IssuedToken, expiresInSeconds: Long)

/** Signs the JWT authorization grant (RFC 10092 section 2.3.3).
  *
  * Claims: `iss` (this AS), `sub`, a single `aud` naming B's AS, `iat`, `exp`, a fresh `jti` so B's AS can refuse a
  * second use (section 5.5), `scope` if there is one, `client_id` of the requesting client (RFC 8693 section 4.3), and
  * the transcribed claims.
  */
final class JwtGrantIssuer[F[_]: Sync](config: TokenExchangeConfig, key: SigningKey) {

  /** For B's AS, which verifies the grants: serve it at the `jwks_uri` of this AS's metadata. */
  def publicJwks: JWKSet = new JWKSet(key.publicJwk)

  def issue(
      content: GrantContent,
      partner: PartnerDomain,
      client: Option[ClientId],
      subjectExpiresAt: Option[Instant]
  ): F[IssuedGrant] =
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
          .audience(partner.audienceValue)
          .issueTime(Date.from(now))
          .expirationTime(Date.from(exp))
          .jwtID(UUID.randomUUID().toString)
          .build()
        IssuedGrant(
          key.sign(config.grantType.headerValue, claims),
          math.max(1L, (exp.toEpochMilli - now.toEpochMilli) / 1000)
        )
      }
    }
}
