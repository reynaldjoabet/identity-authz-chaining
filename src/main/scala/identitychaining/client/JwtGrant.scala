package identitychaining.client

import identitychaining.model.*

/** The JWT grant from domain A's AS (RFC 10092 section 2.3.3). */
final case class JwtGrant(assertion: Assertion, expiresIn: Option[Long], scope: Option[Set[Scope]])
