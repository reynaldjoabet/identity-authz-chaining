package identitychaining.core.http

import java.net.{URLDecoder, URLEncoder}
import java.nio.charset.StandardCharsets
import java.util.Base64
import scala.util.Try

import identitychaining.core.domain.oauth.{BasicCredentials, OAuthError}

/** What follows `Basic` in an `Authorization` header that carries client credentials. RFC 6749 section 2.3.1: the id
  * and the secret are form-urlencoded before they are joined and Base64-encoded.
  */
private[identitychaining] object BasicToken {

  def encode(credentials: BasicCredentials): String = {
    def enc(s: String) = URLEncoder.encode(s, StandardCharsets.UTF_8)
    Base64.getEncoder.encodeToString(
      s"${enc(credentials.username)}:${enc(credentials.password)}".getBytes(StandardCharsets.UTF_8)
    )
  }

  def decode(token: String): Either[OAuthError, BasicCredentials] = {
    val decoded = for {
      raw <- Try(String(Base64.getDecoder.decode(token), StandardCharsets.UTF_8)).toOption
      colon = raw.indexOf(':')
      if colon > 0
      id     <- Try(URLDecoder.decode(raw.take(colon), StandardCharsets.UTF_8)).toOption
      secret <- Try(URLDecoder.decode(raw.drop(colon + 1), StandardCharsets.UTF_8)).toOption
    } yield BasicCredentials(id, secret)
    decoded.toRight(OAuthError.invalidClient("malformed Basic credentials", usedBasic = true))
  }

  /** The answer to an `Authorization` header with any other scheme. */
  val unsupportedScheme: OAuthError = OAuthError.invalidClient("unsupported Authorization scheme", usedBasic = false)
}
