package identitychaining.http

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.IdentityChaining
import identitychaining.model.Scope
import identitychaining.oauth.{OAuthError, TokenResponse}

/** Token endpoint responses as they are sent. */
private[http] object TokenResponseBodies {

  /** A successful token response as it is sent (RFC 6749 section 5.1, RFC 8693 section 2.2.1). */
  final case class TokenBody(
      accessToken: String,
      issuedTokenType: Option[String],
      tokenType: String,
      expiresIn: Option[Long],
      scope: Option[String]
  )

  object TokenBody {
    given codec: JsonValueCodec[TokenBody] =
      JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

    def from(t: TokenResponse): TokenBody =
      t match {
        case TokenResponse.TokenExchange(grant, expiresIn, scope) =>
          TokenBody(
            grant.value,
            Some(IdentityChaining.JwtTokenType),
            IdentityChaining.NotApplicableTokenType,
            expiresIn,
            scope.map(Scope.render)
          )
        case TokenResponse.AccessToken(token, tokenType, expiresIn, scope) =>
          TokenBody(token.value, None, tokenType, expiresIn, scope.map(Scope.render))
      }
  }

  /** An error response as it is sent (RFC 6749 section 5.2). */
  final case class ErrorBody(error: String, errorDescription: String, errorUri: Option[String])

  object ErrorBody {
    given codec: JsonValueCodec[ErrorBody] =
      JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

    def from(e: OAuthError): ErrorBody =
      ErrorBody(e.error.value, allowedChars(e.description), e.uri.map(u => u: String))

    /** RFC 6749 section 5.2: `error_description` MUST NOT include characters outside %x20-21 / %x23-5B / %x5D-7E. A
      * description can quote the request, so the others, `"` and `\\` included, are written as '?'.
      */
    private def allowedChars(s: String): String =
      s.map(c => if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') c else '?')
  }
}
