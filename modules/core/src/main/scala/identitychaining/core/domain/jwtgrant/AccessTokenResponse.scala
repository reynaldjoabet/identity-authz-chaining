package identitychaining.core.domain.jwtgrant

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.AccessTokenType
import identitychaining.core.json.makerConfig

/** The access token response of domain B's AS (RFC 6749 section 5.1; RFC 10092 section 2.4.3). There is never a refresh
  * token: B's AS SHOULD NOT issue one (RFC 10092 section 5.4).
  *
  * @param tokenType
  *   `token_type`: B's AS issues [[identitychaining.core.domain.oauth.AccessTokenType.Bearer]]
  */
final case class AccessTokenResponse(
    accessToken: IssuedToken,
    tokenType: AccessTokenType,
    expiresIn: Option[Long],
    scope: Option[Set[Scope]] = None
)

object AccessTokenResponse {

  /** Written by B's token endpoint, read by the client. Read: `access_token` and `token_type` are required and checked,
    * unknown fields, such as a `refresh_token`, are skipped and `null` counts as absent.
    */
  given codec: JsonValueCodec[AccessTokenResponse] =
    JsonCodecMaker.make(makerConfig)
}
