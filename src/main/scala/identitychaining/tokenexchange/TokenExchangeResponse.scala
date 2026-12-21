package identitychaining.tokenexchange

import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*

import identitychaining.model.*
import identitychaining.oauth.AccessTokenType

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
  given codec: JsonValueCodec[TokenExchangeResponse] = Json.objectCodec[TokenExchangeResponse] { (x, out) =>
    Json.writeString(out, "access_token", x.jwtAuthorizationGrant.value)
    Json.writeString(out, "issued_token_type", TokenTypeId.Jwt)
    Json.writeString(out, "token_type", AccessTokenType.NotApplicable)
    x.expiresIn.foreach(Json.writeLong(out, "expires_in", _))
    x.scope.foreach(s => Json.writeString(out, "scope", Scope.render(s)))
  } { in =>
    var accessToken     = Option.empty[String]
    var issuedTokenType = Option.empty[String]
    var expiresIn       = Option.empty[Long]
    var scope           = Option.empty[String]
    Json.readMembers(in) {
      case "access_token"      => accessToken = Json.optionalString(in)
      case "issued_token_type" => issuedTokenType = Json.optionalString(in)
      case "expires_in"        => expiresIn = Json.optionalLong(in)
      case "scope"             => scope = Json.optionalString(in)
      case _                   => in.skip()
    }
    if (!issuedTokenType.contains(TokenTypeId.Jwt))
      in.decodeError(s"issued_token_type is ${issuedTokenType.getOrElse("missing")}, not ${TokenTypeId.Jwt}")
    TokenExchangeResponse(
      Assertion
        .either(accessToken.getOrElse(in.decodeError("access_token is missing")))
        .valueOr(e => in.decodeError(s"access_token: $e")),
      expiresIn,
      scope.traverse(Scope.parse).valueOr(e => in.decodeError(s"scope: $e"))
    )
  }
}
