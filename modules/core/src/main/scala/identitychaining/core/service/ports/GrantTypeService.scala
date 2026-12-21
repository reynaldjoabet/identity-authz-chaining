package identitychaining.core.service.ports

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}

/** Handles the token requests of one grant type. */
trait GrantTypeService[F[_]] {

  /** The successful response it gives, such as a token exchange response (RFC 8693 section 2.2.1). */
  type Response

  /** The `grant_type` value this handles. */
  def grantType: GrantType

  /** How [[Response]] is written as the JSON body. */
  def responseCodec: JsonValueCodec[Response]

  /** @param basic
    *   the request's `Authorization: Basic` credentials, if any
    * @param form
    *   the decoded body, not checked yet apart from `grant_type`
    */
  def handle(basic: Option[BasicCredentials], form: TokenRequestForm): F[Either[OAuthError, Response]]
}
