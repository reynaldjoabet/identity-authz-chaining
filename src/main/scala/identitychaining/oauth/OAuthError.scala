package identitychaining.oauth

import scala.concurrent.duration.FiniteDuration

import identitychaining.model.HttpsUrl

/** An OAuth error response from a token endpoint (RFC 6749 section 5.2).
  *
  * @param basicChallenge
  *   send `WWW-Authenticate: Basic` with the 401: RFC 6749 section 5.2 requires it when the client tried HTTP Basic
  * @param retryAfter
  *   sent as `Retry-After` with `temporarily_unavailable`, the one error a client should retry as it is
  */
final case class OAuthError(
    error: OAuthErrorCode,
    description: String,
    uri: Option[HttpsUrl] = None,
    status: Int = 400,
    retryAfter: Option[FiniteDuration] = None,
    basicChallenge: Boolean = false
)

object OAuthError {
  def invalidRequest(d: String): OAuthError       = OAuthError(OAuthErrorCode.InvalidRequest, d)
  def invalidGrant(d: String): OAuthError         = OAuthError(OAuthErrorCode.InvalidGrant, d)
  def invalidScope(d: String): OAuthError         = OAuthError(OAuthErrorCode.InvalidScope, d)
  def invalidTarget(d: String): OAuthError        = OAuthError(OAuthErrorCode.InvalidTarget, d)
  def unsupportedGrantType(d: String): OAuthError = OAuthError(OAuthErrorCode.UnsupportedGrantType, d)

  /** RFC 6749 section 5.2: 401 when the client authenticated with an Authorization header, otherwise 400 or 401. */
  def invalidClient(d: String, usedBasic: Boolean): OAuthError =
    OAuthError(OAuthErrorCode.InvalidClient, d, status = 401, basicChallenge = usedBasic)

  def keysUnavailable(d: String, retryAfter: FiniteDuration): OAuthError =
    OAuthError(OAuthErrorCode.TemporarilyUnavailable, d, status = 503, retryAfter = Some(retryAfter))
}
