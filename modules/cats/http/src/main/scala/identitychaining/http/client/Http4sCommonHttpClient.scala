package identitychaining.http.client

import cats.effect.{Async, Resource}
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.headers.Authorization
import org.http4s.{AuthScheme, Credentials, UrlForm}
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.BasicCredentials
import identitychaining.core.http.{BasicToken, OutgoingAddresses}
import identitychaining.core.service.CommonHttpClient

/** The [[identitychaining.core.service.CommonHttpClient]] adapter on an http4s client. Redirects are followed only if
  * `client` does so.
  */
final class Http4sCommonHttpClient[F[_]: Async](client: Client[F]) extends CommonHttpClient[F] {
  import Http4sCommonHttpClient.*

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

object Http4sCommonHttpClient {

  /** On an [[emberClient]], closed when the resource is released.
    *
    * @param timeout
    *   how long one request may take, connecting included. Each call also has its own timeout, and the shorter one
    *   applies, so pass a client config's timeout here if it is longer than the default.
    * @param addresses
    *   which addresses it may connect to
    */
  def ember[F[_]: {Async, Network}](
      timeout: PositiveDuration = PositiveDuration(10, SECONDS),
      addresses: OutgoingAddresses = OutgoingAddresses.PublicOnly
  ): Resource[F, CommonHttpClient[F]] =
    emberClient[F](timeout = timeout, addresses = addresses).map(client => Http4sCommonHttpClient[F](client))

  private def authorization(basic: BasicCredentials): Authorization =
    Authorization(Credentials.Token(AuthScheme.Basic, BasicToken.encode(basic)))
}
