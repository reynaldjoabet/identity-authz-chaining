package identitychaining.jwtgrant

import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*

import identitychaining.model.*
import identitychaining.oauth.AccessTokenType

/** The access token response of domain B's AS (RFC 6749 section 5.1; RFC 10092 section 2.4.3). There is never a refresh
  * token: B's AS SHOULD NOT issue one (RFC 10092 section 5.4).
  *
  * @param tokenType
  *   `token_type`: B's AS issues [[AccessTokenType.Bearer]]
  */
final case class AccessTokenResponse(
    accessToken: IssuedToken,
    tokenType: AccessTokenType,
    expiresIn: Option[Long],
    scope: Option[Set[Scope]] = None
)

object AccessTokenResponse {

  /** Written by B's token endpoint, read by the client. Read: unknown fields, such as a `refresh_token`, are skipped
    * and `null` counts as absent.
    */
  given codec: JsonValueCodec[AccessTokenResponse] = Json.objectCodec[AccessTokenResponse] { (x, out) =>
    Json.writeString(out, "access_token", x.accessToken.value)
    Json.writeString(out, "token_type", x.tokenType)
    x.expiresIn.foreach(Json.writeLong(out, "expires_in", _))
    x.scope.foreach(s => Json.writeString(out, "scope", Scope.render(s)))
  } { in =>
    var accessToken = Option.empty[String]
    var tokenType   = Option.empty[String]
    var expiresIn   = Option.empty[Long]
    var scope       = Option.empty[String]
    Json.readMembers(in) {
      case "access_token" => accessToken = Json.optionalString(in)
      case "token_type"   => tokenType = Json.optionalString(in)
      case "expires_in"   => expiresIn = Json.optionalLong(in)
      case "scope"        => scope = Json.optionalString(in)
      case _              => in.skip()
    }
    AccessTokenResponse(
      IssuedToken
        .either(accessToken.getOrElse(in.decodeError("access_token is missing")))
        .valueOr(e => in.decodeError(s"access_token: $e")),
      AccessTokenType
        .either(tokenType.getOrElse(in.decodeError("token_type is missing")))
        .valueOr(e => in.decodeError(s"token_type: $e")),
      expiresIn,
      scope.traverse(Scope.parse).valueOr(e => in.decodeError(s"scope: $e"))
    )
  }
}
