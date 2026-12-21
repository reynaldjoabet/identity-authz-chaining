package identitychaining.client

import identitychaining.model.*

/** The access token from domain B's AS (RFC 10092 section 2.4.3). */
final case class AccessToken(token: IssuedToken, tokenType: String, expiresIn: Option[Long], scope: Option[Set[Scope]])
