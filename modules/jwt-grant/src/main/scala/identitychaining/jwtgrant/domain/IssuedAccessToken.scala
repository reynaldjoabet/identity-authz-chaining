package identitychaining.jwtgrant.domain

import identitychaining.core.domain.*

/** An access token and how many seconds it is valid. */
final case class IssuedAccessToken(token: IssuedToken, expiresInSeconds: Long)
