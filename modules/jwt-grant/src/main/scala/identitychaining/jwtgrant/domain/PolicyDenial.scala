package identitychaining.jwtgrant.domain

import identitychaining.core.domain.*

/** Why local policy refused. RFC 10092 section 2.4.2 lets B's AS deny by policy. */
enum PolicyDenial derives CanEqual {

  /** `invalid_grant`, e.g. this user may not come in from that domain. */
  case Denied(reason: String)

  /** `invalid_scope`: nothing of what was asked for may be granted. */
  case ScopeRefused

  /** `invalid_target`: this domain's users may not get tokens for this resource. */
  case ResourceRefused(resource: ResourceUri)
}
