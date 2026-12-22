package identitychaining.core.domain.oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import scala.concurrent.duration.{FiniteDuration, SECONDS}

import identitychaining.core.domain.*
import identitychaining.core.json.{makerConfig, mappedCodec}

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

  /** As many token requests as the server takes on are being answered. Nothing was done for this one, so the client can
    * send it again as it is, a JWT with a `jti` included.
    */
  val serverBusy: OAuthError =
    OAuthError(
      OAuthErrorCode.TemporarilyUnavailable,
      Some("the server is busy"),
      status = 503,
      retryAfter = Some(FiniteDuration(1, SECONDS))
    )

  /** The JSON body. Written: `error`, `error_description` with only the characters RFC 6749 allows, and `error_uri`.
    * Read: `error` is required and must be 1*NQSCHAR; `error_description` and `error_uri` are optional, `null` counts
    * as absent, an `error_uri` that is not an https URL is dropped, and unknown fields are skipped. What is not in the
    * body keeps its default: the client sets `status`.
    */
  given codec: JsonValueCodec[OAuthError] =
    mappedCodec(Body.codec)(b => Right(OAuthError(b.error, b.errorDescription, b.errorUri.flatMap(HttpsUrl.option)))) {
      x => Body(x.error, x.description.map(replaceDisallowedChars), x.uri.map(u => u))
    }

  /** The JSON as it is. */
  private final case class Body(error: OAuthErrorCode, errorDescription: Option[String], errorUri: Option[String])

  private object Body {
    val codec: JsonValueCodec[Body] =
      JsonCodecMaker.make(makerConfig)
  }

  /** RFC 6749 section 5.2: `error_description` MUST NOT include characters outside %x20-21 / %x23-5B / %x5D-7E. A
    * description can quote the request, so the others, `"` and `\\` included, are written as '?'.
    */
  private def replaceDisallowedChars(s: String): String =
    s.map(c => if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') c else '?')
}
