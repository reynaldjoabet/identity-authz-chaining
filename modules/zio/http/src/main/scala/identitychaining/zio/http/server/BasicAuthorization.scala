package identitychaining.zio.http.server

import zio.http.Request

import identitychaining.core.domain.oauth.{BasicCredentials, OAuthError}
import identitychaining.core.http.BasicToken

/** The client credentials of an `Authorization: Basic` header (RFC 6749 section 2.3.1). */
private[http] object BasicAuthorization {

  /** Reads the header itself: zio-http's own parser knows nothing of the form-urlencoding RFC 6749 asks for. The scheme
    * is case-insensitive (RFC 9110 section 11.1).
    */
  def credentials(request: Request): Either[OAuthError, Option[BasicCredentials]] =
    request.headers.get("Authorization") match {
      case None        => Right(None)
      case Some(value) =>
        val (scheme, token) = value.trim.span(_ != ' ')
        if (scheme.equalsIgnoreCase("Basic")) BasicToken.decode(token.trim).map(Some(_))
        else Left(BasicToken.unsupportedScheme)
    }
}
