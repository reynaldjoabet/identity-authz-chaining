package identitychaining.redemption

import identitychaining.oauth.AuthenticatedClient

/** Mints the access token for domain B's resources. Its format is this AS's business; RFC 10092 does not define it. */
trait AccessTokenIssuer[F[_]] {
  def issue(grant: ValidatedGrant, access: GrantedAccess, client: Option[AuthenticatedClient]): F[IssuedAccessToken]
}
