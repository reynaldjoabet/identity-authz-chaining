package identitychaining.zio.core.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import zio.IO

import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}

/** Handles the token requests of one grant type. */
trait GrantTypeService {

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
  def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[OAuthError, Response]
}
