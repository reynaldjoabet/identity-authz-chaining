package identitychaining.service.jwtgrant

import identitychaining.model.clientauth.AuthenticatedClient
import identitychaining.model.jwtgrant.{GrantedAccess, IssuedAccessToken, ValidatedJwtAuthorizationGrant}

/** Mints the access token for domain B's resources. Its format is this AS's business; RFC 10092 does not define it. */
trait AccessTokenIssuanceService[F[_]] {
  def issue(
      grant: ValidatedJwtAuthorizationGrant,
      access: GrantedAccess,
      client: Option[AuthenticatedClient]
  ): F[IssuedAccessToken]
}
