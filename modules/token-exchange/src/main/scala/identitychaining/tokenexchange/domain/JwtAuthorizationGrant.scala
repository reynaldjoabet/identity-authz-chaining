package identitychaining.tokenexchange.domain

import identitychaining.core.domain.*

/** A JWT authorization grant this AS has signed (RFC 10092 section 2.3.3), and how many seconds it is valid. */
final case class JwtAuthorizationGrant(assertion: Assertion, expiresInSeconds: Long)
