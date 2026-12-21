package identitychaining.oauth

import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*

import identitychaining.model.*

/** A successful token endpoint response (RFC 6749 section 5.1), in one of the two RFC 10092 uses. The token endpoint
  * writes it and the client reads it, both with [[TokenResponse.codec]]. There is never a refresh token: B's AS SHOULD
  * NOT issue one (RFC 10092 section 5.4), and A's grant is not an access token.
  */
enum TokenResponse derives CanEqual {

  /** The token exchange response of domain A's AS (RFC 8693 section 2.2.1; RFC 10092 section 2.3.3). It is sent with
    * `issued_token_type` `urn:ietf:params:oauth:token-type:jwt` and `token_type` `N_A`: both are fixed, so they are not
    * fields.
    *
    * @param jwtAuthorizationGrant
    *   the JWT authorization grant for domain B's AS, sent as `access_token`: that is only Token Exchange's field name
    */
  case TokenExchange(jwtAuthorizationGrant: Assertion, expiresIn: Option[Long], scope: Option[Set[Scope]] = None)

  /** The access token response of domain B's AS (RFC 6749 section 5.1; RFC 10092 section 2.4.3).
    *
    * @param tokenType
    *   `token_type`, such as `Bearer`
    */
  case AccessToken(
      accessToken: IssuedToken,
      tokenType: String,
      expiresIn: Option[Long],
      scope: Option[Set[Scope]] = None
  )

  /** `expires_in`: seconds until the token expires. RECOMMENDED, so a client may receive none. */
  def expiresIn: Option[Long]

  /** `scope`: sent when it differs from what the client asked for (RFC 6749 section 5.1). */
  def scope: Option[Set[Scope]]
}

object TokenResponse {

  /** RFC 8693 section 2.2.1: the `token_type` of an issued token that is not an access token, such as the JWT
    * authorization grant.
    */
  private inline val NotApplicableTokenType = "N_A"

  /** The response as JSON. Written: a [[TokenExchange]] with `issued_token_type` JWT and `token_type` `N_A`, an
    * [[AccessToken]] without `issued_token_type`. Read: `issued_token_type` JWT makes a [[TokenExchange]], anything
    * else an [[AccessToken]]; unknown fields, such as a `refresh_token`, are skipped, and `null` counts as absent.
    */
  given codec: JsonValueCodec[TokenResponse] = new JsonValueCodec[TokenResponse] {

    // jsoniter's convention: the value for a JSON null. A token response is never null.
    def nullValue: TokenResponse = null.asInstanceOf[TokenResponse]

    def encodeValue(x: TokenResponse, out: JsonWriter): Unit = {
      out.writeObjectStart()
      x match {
        case TokenExchange(grant, _, _) =>
          string(out, "access_token", grant.value)
          string(out, "issued_token_type", TokenTypeId.Jwt)
          string(out, "token_type", NotApplicableTokenType)
        case AccessToken(token, tokenType, _, _) =>
          string(out, "access_token", token.value)
          string(out, "token_type", tokenType)
      }
      x.expiresIn.foreach { seconds =>
        out.writeNonEscapedAsciiKey("expires_in")
        out.writeVal(seconds)
      }
      x.scope.foreach(s => string(out, "scope", Scope.render(s)))
      out.writeObjectEnd()
    }

    def decodeValue(in: JsonReader, default: TokenResponse): TokenResponse = {
      var accessToken     = Option.empty[String]
      var tokenType       = Option.empty[String]
      var issuedTokenType = Option.empty[String]
      var expiresIn       = Option.empty[Long]
      var scope           = Option.empty[String]
      if (!in.isNextToken('{')) in.decodeError("expected a JSON object")
      if (!in.isNextToken('}')) {
        in.rollbackToken()
        while ({
          in.readKeyAsString() match {
            case "access_token"      => accessToken = optional(in, in.readString(null))
            case "token_type"        => tokenType = optional(in, in.readString(null))
            case "issued_token_type" => issuedTokenType = optional(in, in.readString(null))
            case "expires_in"        => expiresIn = optional(in, in.readLong())
            case "scope"             => scope = optional(in, in.readString(null))
            case _                   => in.skip()
          }
          in.isNextToken(',')
        }) ()
        if (!in.isCurrentToken('}')) in.objectEndOrCommaError()
      }
      val token  = accessToken.getOrElse(in.decodeError("access_token is missing"))
      val scopes = scope.traverse(Scope.parse).valueOr(e => in.decodeError(s"scope: $e"))
      if (issuedTokenType.contains(TokenTypeId.Jwt))
        TokenExchange(Assertion.either(token).valueOr(e => in.decodeError(s"access_token: $e")), expiresIn, scopes)
      else
        AccessToken(
          IssuedToken.either(token).valueOr(e => in.decodeError(s"access_token: $e")),
          tokenType.getOrElse(in.decodeError("token_type is missing")),
          expiresIn,
          scopes
        )
    }
  }

  private def string(out: JsonWriter, key: String, value: String): Unit = {
    out.writeNonEscapedAsciiKey(key)
    out.writeVal(value)
  }

  /** The value at the reader, or `None` for a JSON `null`. */
  private def optional[A](in: JsonReader, read: => A): Option[A] =
    if (in.isNextToken('n')) in.readNullOrError(None, "expected a value or null")
    else {
      in.rollbackToken()
      Some(read)
    }
}
