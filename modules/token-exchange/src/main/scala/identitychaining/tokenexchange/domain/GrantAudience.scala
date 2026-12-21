package identitychaining.tokenexchange.domain

import identitychaining.core.domain.*

/** What goes in the grant's `aud`: it MUST identify the AS of domain B (RFC 10092 section 2.3.3). */
enum GrantAudience derives CanEqual {

  /** B's issuer identifier (RFC 8414 section 2). */
  case Issuer

  /** B's token endpoint URL (RFC 7523 section 3). */
  case TokenEndpoint(url: HttpsUrl)
}
