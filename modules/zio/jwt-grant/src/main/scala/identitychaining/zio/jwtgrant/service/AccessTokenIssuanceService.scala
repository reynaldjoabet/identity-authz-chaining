package identitychaining.zio.jwtgrant.service

import zio.UIO

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.jwtgrant.domain.{GrantedAccess, IssuedAccessToken, ValidatedJwtAuthorizationGrant}

/** Mints the access token for domain B's resources. Its format is this AS's business; RFC 10092 does not define it. */
trait AccessTokenIssuanceService {
  def issue(
      grant: ValidatedJwtAuthorizationGrant,
      access: GrantedAccess,
      client: Option[AuthenticatedClient]
  ): UIO[IssuedAccessToken]
}
