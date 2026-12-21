package identitychaining.oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import scala.concurrent.duration.FiniteDuration

import identitychaining.model.HttpsUrl

/** An OAuth error response from a token endpoint (RFC 6749 section 5.2). The token endpoint writes it and the client
  * reads it, both with [[OAuthError.codec]]; only `error`, `description` and `uri` are in the JSON body.
  *
  * @param description
  *   `error_description`: OPTIONAL, so another AS may leave it out. The token endpoints here always send one
  * @param uri
  *   `error_uri`
  * @param status
  *   the HTTP status; when read, the client sets the status it received
  * @param retryAfter
  *   sent as `Retry-After` with `temporarily_unavailable`, the one error a client should retry as it is
  * @param basicChallenge
  *   send `WWW-Authenticate: Basic` with the 401: RFC 6749 section 5.2 requires it when the client tried HTTP Basic
  */
final case class OAuthError(
    error: OAuthErrorCode,
    description: Option[String],
    uri: Option[HttpsUrl] = None,
    status: Int = 400,
    retryAfter: Option[FiniteDuration] = None,
    basicChallenge: Boolean = false
)

object OAuthError {
  def invalidRequest(d: String): OAuthError       = OAuthError(OAuthErrorCode.InvalidRequest, Some(d))
  def invalidGrant(d: String): OAuthError         = OAuthError(OAuthErrorCode.InvalidGrant, Some(d))
  def invalidScope(d: String): OAuthError         = OAuthError(OAuthErrorCode.InvalidScope, Some(d))
  def invalidTarget(d: String): OAuthError        = OAuthError(OAuthErrorCode.InvalidTarget, Some(d))
  def unsupportedGrantType(d: String): OAuthError = OAuthError(OAuthErrorCode.UnsupportedGrantType, Some(d))

  /** RFC 6749 section 5.2: 401 when the client authenticated with an Authorization header, otherwise 400 or 401. */
  def invalidClient(d: String, usedBasic: Boolean): OAuthError =
    OAuthError(OAuthErrorCode.InvalidClient, Some(d), status = 401, basicChallenge = usedBasic)

  def keysUnavailable(d: String, retryAfter: FiniteDuration): OAuthError =
    OAuthError(OAuthErrorCode.TemporarilyUnavailable, Some(d), status = 503, retryAfter = Some(retryAfter))

  /** The JSON body. Written: `error`, `error_description` with only the characters RFC 6749 allows, and `error_uri`.
    * Read: `error` is required and must be 1*NQSCHAR; `error_description` and `error_uri` are optional, `null` counts
    * as absent, an `error_uri` that is not an https URL is dropped, and unknown fields are skipped. What is not in the
    * body keeps its default: the client sets `status`.
    */
  given codec: JsonValueCodec[OAuthError] = new JsonValueCodec[OAuthError] {

    // jsoniter's convention: the value for a JSON null. An error response is never null.
    def nullValue: OAuthError = null.asInstanceOf[OAuthError]

    def encodeValue(x: OAuthError, out: JsonWriter): Unit = {
      out.writeObjectStart()
      out.writeNonEscapedAsciiKey("error")
      out.writeVal(x.error)
      x.description.foreach { d =>
        out.writeNonEscapedAsciiKey("error_description")
        out.writeVal(allowedChars(d))
      }
      x.uri.foreach { u =>
        out.writeNonEscapedAsciiKey("error_uri")
        out.writeVal(u: String)
      }
      out.writeObjectEnd()
    }

    def decodeValue(in: JsonReader, default: OAuthError): OAuthError = {
      var error       = Option.empty[String]
      var description = Option.empty[String]
      var uri         = Option.empty[String]
      if (!in.isNextToken('{')) in.decodeError("expected a JSON object")
      if (!in.isNextToken('}')) {
        in.rollbackToken()
        while ({
          in.readKeyAsString() match {
            case "error"             => error = optionalString(in)
            case "error_description" => description = optionalString(in)
            case "error_uri"         => uri = optionalString(in)
            case _                   => in.skip()
          }
          in.isNextToken(',')
        }) ()
        if (!in.isCurrentToken('}')) in.objectEndOrCommaError()
      }
      val code = error.getOrElse(in.decodeError("error is missing"))
      OAuthError(
        OAuthErrorCode.either(code).fold(e => in.decodeError(s"error: $e"), identity),
        description,
        uri.flatMap(u => HttpsUrl.either(u).toOption)
      )
    }
  }

  /** RFC 6749 section 5.2: `error_description` MUST NOT include characters outside %x20-21 / %x23-5B / %x5D-7E. A
    * description can quote the request, so the others, `"` and `\\` included, are written as '?'.
    */
  private def allowedChars(s: String): String =
    s.map(c => if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') c else '?')

  /** The string at the reader, or `None` for a JSON `null`. */
  private def optionalString(in: JsonReader): Option[String] =
    if (in.isNextToken('n')) in.readNullOrError(None, "expected a string or null")
    else {
      in.rollbackToken()
      Some(in.readString(null))
    }
}
