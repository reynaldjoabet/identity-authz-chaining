package identitychaining.oauth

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
