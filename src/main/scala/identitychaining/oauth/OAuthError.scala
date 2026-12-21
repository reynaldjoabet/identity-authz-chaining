package identitychaining.oauth

import scala.concurrent.duration.FiniteDuration

import identitychaining.model.HttpsUrl

/** The error codes the token endpoints return.
  *
  * @param value
  *   the `error` parameter as it is sent
  */
enum OAuthErrorCode(val value: String) derives CanEqual {
  // RFC 6749 section 5.2
  case InvalidRequest       extends OAuthErrorCode("invalid_request")
  case InvalidClient        extends OAuthErrorCode("invalid_client")
  case InvalidGrant         extends OAuthErrorCode("invalid_grant")
  case UnauthorizedClient   extends OAuthErrorCode("unauthorized_client")
  case UnsupportedGrantType extends OAuthErrorCode("unsupported_grant_type")
  case InvalidScope         extends OAuthErrorCode("invalid_scope")
  // RFC 8707 section 2 and RFC 8693 section 2.2.2
  case InvalidTarget extends OAuthErrorCode("invalid_target")
  // Defined in RFC 6749 section 4.1.2.1; used here when another party's keys cannot be fetched
  case TemporarilyUnavailable extends OAuthErrorCode("temporarily_unavailable")
}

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
