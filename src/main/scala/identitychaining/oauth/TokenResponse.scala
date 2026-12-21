package identitychaining.oauth

import identitychaining.model.*

/** A successful token endpoint response: one of the two RFC 10092 uses, both sent as RFC 6749 section 5.1 says. There
  * is never a refresh token: B's AS SHOULD NOT issue one (RFC 10092 section 5.4), and A's grant is not an access token.
  */
enum TokenResponse derives CanEqual {

  /** The token exchange response of domain A's AS (RFC 8693 section 2.2.1; RFC 10092 section 2.3.3). It is sent with
    * `issued_token_type` `urn:ietf:params:oauth:token-type:jwt` and `token_type` `N_A`: both are fixed, so they are not
    * fields.
    *
    * @param jwtAuthorizationGrant
    *   the JWT authorization grant for domain B's AS, sent as `access_token`: that is only Token Exchange's field name
    */
  case TokenExchange(jwtAuthorizationGrant: Assertion, expiresIn: Option[Long], scope: Option[Set[Scope]] = None)

  /** The access token response of domain B's AS (RFC 6749 section 5.1; RFC 10092 section 2.4.3).
    *
    * @param tokenType
    *   `token_type`, such as `Bearer`
    */
  case AccessToken(
      accessToken: IssuedToken,
      tokenType: String,
      expiresIn: Option[Long],
      scope: Option[Set[Scope]] = None
  )

  /** `expires_in`: seconds until the token expires. RECOMMENDED, so a client may receive none. */
  def expiresIn: Option[Long]

  /** `scope`: sent when it differs from what the client asked for (RFC 6749 section 5.1). */
  def scope: Option[Set[Scope]]
}
