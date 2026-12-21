package identitychaining.exchange

import identitychaining.model.*

/** A signed JWT grant and how many seconds it is valid. */
final case class IssuedGrant(token: IssuedToken, expiresInSeconds: Long)
