package identitychaining.http.server

import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import org.http4s.headers.Authorization
import org.http4s.{AuthScheme, Credentials, Request}
import org.typelevel.ci.CIString
import scala.util.Try

import identitychaining.core.domain.oauth.{BasicCredentials, OAuthError}

/** The client credentials of an `Authorization: Basic` header (RFC 6749 section 2.3.1). */
private[http] object BasicAuthorization {

  private given CanEqual[CIString, CIString] = CanEqual.derived

  /** RFC 6749 section 2.3.1: the id and secret are form-urlencoded before they are put in the header. */
  def credentials[F[_]](req: Request[F]): Either[OAuthError, Option[BasicCredentials]] =
    req.headers.get[Authorization].map(_.credentials) match {
      case None                                                                   => Right(None)
      case Some(Credentials.Token(scheme, token68)) if scheme == AuthScheme.Basic =>
        val decoded = for {
          raw <- Try(new String(Base64.getDecoder.decode(token68), StandardCharsets.UTF_8)).toOption
          colon = raw.indexOf(':')
          if colon > 0
          id     <- Try(URLDecoder.decode(raw.take(colon), StandardCharsets.UTF_8)).toOption
          secret <- Try(URLDecoder.decode(raw.drop(colon + 1), StandardCharsets.UTF_8)).toOption
        } yield BasicCredentials(id, secret)
        decoded.map(Some(_)).toRight(OAuthError.invalidClient("malformed Basic credentials", usedBasic = true))
      case Some(_) => Left(OAuthError.invalidClient("unsupported Authorization scheme", usedBasic = false))
    }
}
