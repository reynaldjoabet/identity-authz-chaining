package identitychaining.oauth

/** Handles the token requests of one grant type. */
trait GrantHandler[F[_]] {

  /** The `grant_type` value this handles. */
  def grantType: String

  /** @param basic
    *   the request's `Authorization: Basic` credentials, if any
    * @param form
    *   the decoded body, not checked yet apart from `grant_type`
    */
  def handle(basic: Option[BasicCredentials], form: Form): F[Either[OAuthError, TokenResponse]]
}
