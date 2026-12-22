package identitychaining.http.client

import cats.effect.{Async, Resource}
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.headers.Authorization
import org.http4s.{AuthScheme, Credentials, UrlForm}
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.BasicCredentials
import identitychaining.core.http.BasicToken
import identitychaining.core.service.OutgoingHttpService

/** The [[identitychaining.core.service.OutgoingHttpService]] adapter on an http4s client. Redirects are followed only
  * if `client` does so.
  */
final class Http4sOutgoingHttpService[F[_]: Async](client: Client[F]) extends OutgoingHttpService[F] {
  import Http4sOutgoingHttpService.*

  def getJson(url: HttpsUrl, maxBodyBytes: ByteLimit, timeout: PositiveDuration): F[Either[String, Array[Byte]]] =
    client.getJson(url, maxBodyBytes, timeout)

  def postForm(
      url: HttpsUrl,
      form: List[(String, String)],
      basic: Option[BasicCredentials],
      maxBodyBytes: ByteLimit,
      timeout: PositiveDuration
  ): F[Either[String, (Int, Array[Byte])]] =
    client.postForm(url, UrlForm(form*), basic.map(authorization), maxBodyBytes, timeout)
}

object Http4sOutgoingHttpService {

  /** On an [[emberClient]], closed when the resource is released.
    *
    * @param timeout
    *   how long one request may take, connecting included. Each call also has its own timeout, and the shorter one
    *   applies, so pass a client config's timeout here if it is longer than the default.
    */
  def ember[F[_]: {Async, Network}](
      timeout: PositiveDuration = PositiveDuration(10, SECONDS)
  ): Resource[F, OutgoingHttpService[F]] =
    emberClient[F](timeout = timeout).map(client => Http4sOutgoingHttpService[F](client))

  private def authorization(basic: BasicCredentials): Authorization =
    Authorization(Credentials.Token(AuthScheme.Basic, BasicToken.encode(basic)))
}
