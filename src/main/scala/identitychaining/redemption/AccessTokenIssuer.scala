package identitychaining.redemption

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import java.util.{Date, UUID}

import identitychaining.jwt.SigningKey
import identitychaining.model.*
import identitychaining.oauth.AuthenticatedClient

/** An access token and how many seconds it is valid. */
final case class IssuedAccessToken(token: IssuedToken, expiresInSeconds: Long)

/** Mints the access token for domain B's resources. Its format is this AS's business; RFC 10092 does not define it. */
trait AccessTokenIssuer[F[_]] {
  def issue(grant: ValidatedGrant, access: GrantedAccess, client: Option[AuthenticatedClient]): F[IssuedAccessToken]
}

/** JWT access tokens in the form of RFC 9068: `typ` `at+jwt`, `iss`, `sub` (the local subject), `aud` (the resource, or
  * the config's default), `iat`, `exp`, `jti`, `client_id` of the authenticated client, `scope`, and the claims the
  * policy copied from the grant.
  */
final class JwtAccessTokenIssuer[F[_]: Sync](config: RedemptionConfig, key: SigningKey) extends AccessTokenIssuer[F] {

  private val typ = new JOSEObjectType("at+jwt")

  /** For resource servers that verify the tokens. */
  def publicJwks: JWKSet = new JWKSet(key.publicJwk)

  def issue(grant: ValidatedGrant, access: GrantedAccess, client: Option[AuthenticatedClient]): F[IssuedAccessToken] =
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
        IssuedAccessToken(key.sign(typ, claims), config.accessTokenTtl.toSeconds.max(1L))
      }
    }
}
