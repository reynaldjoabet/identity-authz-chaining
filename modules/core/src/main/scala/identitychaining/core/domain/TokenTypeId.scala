package identitychaining.core.domain

import io.github.iltotore.iron.*

/** A token type identifier (RFC 8693 section 3), such as `urn:ietf:params:oauth:token-type:access_token`. The set is
  * open: any absolute URI may name a token type, so the values below are the registered ones, not all there are.
  */
type TokenTypeId = TokenTypeId.T
object TokenTypeId extends RefinedSubtype[String, ResourceUriConstraint] {
  given CanEqual[T, T] = CanEqual.derived

  /** RFC 7519 section 9: a JWT. The `issued_token_type` of the JWT authorization grant (RFC 10092 section 2.3.3). */
  val Jwt: TokenTypeId = assume("urn:ietf:params:oauth:token-type:jwt")

  /** RFC 8693 section 3: an OAuth 2.0 access token issued by the AS that receives the request. */
  val AccessToken: TokenTypeId = assume("urn:ietf:params:oauth:token-type:access_token")

  /** RFC 8693 section 3: an OAuth 2.0 refresh token issued by the AS that receives the request. */
  val RefreshToken: TokenTypeId = assume("urn:ietf:params:oauth:token-type:refresh_token")

  /** RFC 8693 section 3: an OpenID Connect ID Token. */
  val IdToken: TokenTypeId = assume("urn:ietf:params:oauth:token-type:id_token")

  /** RFC 8693 section 3: a base64url-encoded SAML 1.1 assertion. */
  val Saml1: TokenTypeId = assume("urn:ietf:params:oauth:token-type:saml1")

  /** RFC 8693 section 3: a base64url-encoded SAML 2.0 assertion. */
  val Saml2: TokenTypeId = assume("urn:ietf:params:oauth:token-type:saml2")
}
