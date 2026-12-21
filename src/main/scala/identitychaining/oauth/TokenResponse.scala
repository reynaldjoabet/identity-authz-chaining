package identitychaining.oauth

import identitychaining.model.*

/** A successful token response (RFC 6749 section 5.1; RFC 8693 section 2.2.1 adds `issued_token_type`). There is never
  * a refresh token: RFC 10092 section 5.4 says B's AS SHOULD NOT issue one, and A's grant is not an access token.
  *
  * @param scope
  *   sent when it differs from what the client asked for (RFC 6749 section 5.1)
  */
final case class TokenResponse(
    accessToken: IssuedToken,
    tokenType: String,
    expiresIn: Long,
    scope: Option[Set[Scope]] = None,
    issuedTokenType: Option[TokenTypeId] = None
)
