package identitychaining.core.domain.tokenexchange

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.AccessTokenType
import identitychaining.core.json.{makerConfig, mappedCodec}

/** The token exchange response of domain A's AS (RFC 8693 section 2.2.1; RFC 10092 section 2.3.3). It is sent with
  * `issued_token_type` `urn:ietf:params:oauth:token-type:jwt` and `token_type` `N_A`: both are fixed, so they are not
  * fields. There is no refresh token: the grant is not an access token.
  *
  * @param jwtAuthorizationGrant
  *   the JWT authorization grant for domain B's AS, sent as `access_token`: that is only Token Exchange's field name
  */
final case class TokenExchangeResponse(
    jwtAuthorizationGrant: Assertion,
    expiresIn: Option[Long],
    scope: Option[Set[Scope]] = None
)

object TokenExchangeResponse {

  /** Written by A's token endpoint, read by the client. Read: `issued_token_type` must be JWT, since nothing else is a
    * JWT authorization grant; `token_type` is not checked; unknown fields are skipped and `null` counts as absent.
    */
  given codec: JsonValueCodec[TokenExchangeResponse] =
    mappedCodec(Body.codec) { b =>
      if (b.issuedTokenType != TokenTypeId.Jwt)
        Left(s"issued_token_type is ${b.issuedTokenType}, not ${TokenTypeId.Jwt}")
      else Right(TokenExchangeResponse(b.accessToken, b.expiresIn, b.scope))
    } { x =>
      Body(x.jwtAuthorizationGrant, TokenTypeId.Jwt, Some(AccessTokenType.NotApplicable), x.expiresIn, x.scope)
    }

  /** The JSON as it is: the fields in the order they are written. */
  private final case class Body(
      accessToken: Assertion,
      issuedTokenType: String,
      tokenType: Option[String],
      expiresIn: Option[Long],
      scope: Option[Set[Scope]]
  )

  private object Body {
    val codec: JsonValueCodec[Body] =
      JsonCodecMaker.make(makerConfig)
  }
}
