package identitychaining.oauth

/** Handles the token requests of one grant type.
  *
  * @tparam R
  *   the response it gives: a [[TokenResponse.TokenExchange]] or a [[TokenResponse.AccessToken]]
  */
trait GrantTypeHandler[F[_], R <: TokenResponse] {

  /** The `grant_type` value this handles. */
  def grantType: GrantType

  /** @param basic
    *   the request's `Authorization: Basic` credentials, if any
    * @param form
    *   the decoded body, not checked yet apart from `grant_type`
    */
  def handle(basic: Option[BasicCredentials], form: TokenRequestForm): F[Either[OAuthError, R]]
}
