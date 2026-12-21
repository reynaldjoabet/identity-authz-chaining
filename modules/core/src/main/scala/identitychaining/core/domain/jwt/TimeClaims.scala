package identitychaining.core.domain.jwt

import java.time.Instant

/** The time claims of a JWT that passed `identitychaining.core.service.JwtService.checkTimes`.
  *
  * @param expiresAt
  *   `exp`, which every JWT this library accepts must have
  * @param issuedAt
  *   `iat`, if the JWT has one
  */
final case class TimeClaims(expiresAt: Instant, issuedAt: Option[Instant]) derives CanEqual

/** Why a JWT's time claims are refused (RFC 7519 sections 4.1.4, 4.1.5 and 4.1.6). */
enum TimeClaimsError(val message: String) derives CanEqual {
  case MissingExpiry  extends TimeClaimsError("exp is missing")
  case Expired        extends TimeClaimsError("expired")
  case IssuedInFuture extends TimeClaimsError("iat is in the future")
  case NotYetValid    extends TimeClaimsError("nbf is in the future")
}
