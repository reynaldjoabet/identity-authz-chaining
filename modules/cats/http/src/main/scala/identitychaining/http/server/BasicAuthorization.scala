package identitychaining.http.server

import org.http4s.headers.Authorization
import org.http4s.{AuthScheme, Credentials, Request}
import org.typelevel.ci.CIString

import identitychaining.core.domain.oauth.{BasicCredentials, OAuthError}
import identitychaining.core.http.BasicToken

/** The client credentials of an `Authorization: Basic` header (RFC 6749 section 2.3.1). */
private[http] object BasicAuthorization {

  private given CanEqual[CIString, CIString] = CanEqual.derived

  def credentials[F[_]](req: Request[F]): Either[OAuthError, Option[BasicCredentials]] =
    req.headers.get[Authorization].map(_.credentials) match {
      case None                                                                 => Right(None)
      case Some(Credentials.Token(scheme, token)) if scheme == AuthScheme.Basic => BasicToken.decode(token).map(Some(_))
      case Some(_)                                                              => Left(BasicToken.unsupportedScheme)
    }
}
