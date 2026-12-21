package identitychaining.core.domain.oauth

/** The `grant_type` values of the two RFC 10092 token requests. */
enum GrantType(val value: String) derives CanEqual {

  /** RFC 8693 section 2.1: the token exchange at the AS of domain A. */
  case TokenExchange extends GrantType("urn:ietf:params:oauth:grant-type:token-exchange")

  /** RFC 7523 section 2.1: the access token request that presents the JWT authorization grant to the AS of domain B. */
  case JwtBearer extends GrantType("urn:ietf:params:oauth:grant-type:jwt-bearer")
}
