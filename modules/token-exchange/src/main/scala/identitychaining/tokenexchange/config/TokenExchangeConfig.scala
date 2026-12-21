package identitychaining.tokenexchange.config

import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType

/** Settings of the AS of domain A. Each value is checked when it is created, so a bad one fails at start-up.
  *
  * @param issuer
  *   this AS's issuer id: the grant's `iss`
  * @param tokenEndpoint
  *   this AS's token endpoint, for the metadata
  * @param grantLifetime
  *   how long a grant is valid. Short, because a grant is a bearer token (RFC 10092 section 5.5); the RFC's examples
  *   use 60 seconds. It is also capped at the `subject_token`'s `exp`.
  * @param grantType
  *   the grant's `typ`. RFC 10092 defines none; B's AS must expect the same.
  * @param requireClientAuthentication
  *   refuse clients that do not authenticate. RFC 10092 section 5.3 only helps with confidential clients, and section
  *   5.1 follows RFC 9700, so this is on by default.
  * @param errorUri
  *   link for errors an administrator can resolve
  * @param retryAfter
  *   the `Retry-After` sent with `temporarily_unavailable` (503) when keys cannot be fetched
  */
final case class TokenExchangeConfig(
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    grantLifetime: PositiveDuration = PositiveDuration(60, SECONDS),
    grantType: ExpectedJwtType = ExpectedJwtType.Untyped,
    requireClientAuthentication: Boolean = true,
    errorUri: Option[HttpsUrl] = None,
    retryAfter: PositiveDuration = PositiveDuration(30, SECONDS)
)
