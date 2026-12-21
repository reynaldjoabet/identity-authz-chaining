package identitychaining.model.jwtgrant

import identitychaining.model.*

/** An access token and how many seconds it is valid. */
final case class IssuedAccessToken(token: IssuedToken, expiresInSeconds: Long)
