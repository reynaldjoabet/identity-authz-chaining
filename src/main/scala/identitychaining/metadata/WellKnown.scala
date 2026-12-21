package identitychaining.metadata

import cats.syntax.all.*
import java.net.URI
import scala.util.Try

import identitychaining.model.{HttpsUrl, IssuerId}

/** The well-known URLs where an AS or a protected resource publishes its metadata. */
object WellKnown {

  /** RFC 8414 section 3: `/.well-known/oauth-authorization-server`, between the host and the issuer's path. */
  def authorizationServer(issuer: IssuerId): HttpsUrl = {
    val uri = new URI(issuer)
    // An IssuerId is an https URL without query or fragment, so adding to its path keeps it an HttpsUrl.
    HttpsUrl.assume(s"https://${uri.getRawAuthority}/.well-known/oauth-authorization-server${pathOf(uri)}")
  }

  /** OpenID Connect Discovery 1.0 section 4: `/.well-known/openid-configuration`, appended to the issuer. */
  def openIdConfiguration(issuer: IssuerId): HttpsUrl =
    HttpsUrl.assume(issuer.stripSuffix("/") + "/.well-known/openid-configuration")

  /** RFC 9728 section 3.1: `/.well-known/oauth-protected-resource`, between the host and the resource's path. A
    * resource identifier with a query is refused: RFC 9728 discourages it, and where the query goes is not defined.
    */
  def protectedResource(resource: HttpsUrl): Either[String, HttpsUrl] =
    Try(new URI(resource)).toEither.leftMap(_.getMessage).flatMap { uri =>
      if (uri.getRawQuery != null) Left("resource identifiers with a query are not supported")
      else HttpsUrl.either(s"https://${uri.getRawAuthority}/.well-known/oauth-protected-resource${pathOf(uri)}")
    }

  private def pathOf(uri: URI): String = Option(uri.getRawPath).filterNot(p => p.isEmpty || p == "/").getOrElse("")
}
