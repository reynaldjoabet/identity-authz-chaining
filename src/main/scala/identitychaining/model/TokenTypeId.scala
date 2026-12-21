package identitychaining.model

import io.github.iltotore.iron.*

/** A token type identifier (RFC 8693 section 3), such as `urn:ietf:params:oauth:token-type:access_token`. */
type TokenTypeId = TokenTypeId.T
object TokenTypeId extends RefinedSubtype[String, ResourceUriConstraint] {
  given CanEqual[T, T] = CanEqual.derived

  val Jwt: TokenTypeId         = assume(identitychaining.IdentityChaining.JwtTokenType)
  val AccessToken: TokenTypeId = assume(identitychaining.IdentityChaining.AccessTokenType)
  val IdToken: TokenTypeId     = assume(identitychaining.IdentityChaining.IdTokenType)
}
