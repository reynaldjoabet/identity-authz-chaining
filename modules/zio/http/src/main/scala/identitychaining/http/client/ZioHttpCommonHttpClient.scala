package identitychaining.http.client

import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import zio.http.{Body, Client, Header, MediaType, Method, Request, Response, URL}
import zio.{Duration, IO, Layer, URLayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.BasicCredentials
import identitychaining.core.http.{BasicToken, OutgoingAddresses}
import identitychaining.core.service.CommonHttpClient

/** The [[identitychaining.core.service.CommonHttpClient]] adapter on a zio-http client. Redirects are followed only if
  * `client` does so.
  *
  * A GET is sent again if the server closed the connection before it answered, a POST never is (see
  * [[ClosedConnectionRetry]]). `timeout` is for all the tries together.
  *
  * Use [[ZioHttpCommonHttpClient.live]], or check how your own client verifies certificates: zio-http's
  * `Client.default` accepts any (see [[verifyingClient]]).
  */
final class ZioHttpCommonHttpClient(client: Client) extends CommonHttpClient {

  def getJson(url: HttpsUrl, maxBodyBytes: ByteLimit, timeout: PositiveDuration): IO[String, Array[Byte]] =
    send(Method.GET, url, identity, maxBodyBytes, timeout).flatMap {
      case (200, body) => ZIO.succeed(body)
      case (status, _) => ZIO.fail(s"GET $url returned $status")
    }

  def postForm(
      url: HttpsUrl,
      form: List[(String, String)],
      basic: Option[BasicCredentials],
      maxBodyBytes: ByteLimit,
      timeout: PositiveDuration
  ): IO[String, (Int, Array[Byte])] = {
    def enc(s: String) = URLEncoder.encode(s, UTF_8)
    val body           = form.map((name, value) => s"${enc(name)}=${enc(value)}").mkString("&")
    send(
      Method.POST,
      url,
      request => {
        val typed = request.copy(body = Body.fromString(body)).addHeader(FormContentType)
        basic.fold(typed)(b => typed.addHeader("Authorization", s"Basic ${BasicToken.encode(b)}"))
      },
      maxBodyBytes,
      timeout
    )
  }

  private val FormContentType = Header.ContentType(MediaType.application.`x-www-form-urlencoded`)

  private def send(
      method: Method,
      url: HttpsUrl,
      build: Request => Request,
      maxBodyBytes: Int,
      timeout: PositiveDuration
  ): IO[String, (Int, Array[Byte])] = {
    def failed(e: Throwable): String = s"$method $url failed: ${e.getMessage}"

    def read(response: Response): IO[String | Throwable, (Int, Array[Byte])] =
      response.body.asStream.take(maxBodyBytes + 1L).runCollect.flatMap { bytes =>
        if (bytes.length > maxBodyBytes) ZIO.fail(s"$method $url: response too large")
        else ZIO.succeed((response.status.code, bytes.toArray))
      }

    ZIO.fromEither(URL.decode(url)).mapError(e => s"bad URL $url: ${e.getMessage}").flatMap { target =>
      val request = build(Request(method = method, url = target).addHeader(Header.Accept(MediaType.application.json)))
      // The scope ends with the block, so a response that is too large is not read any further.
      val once = ZIO.scoped(client(request).flatMap(read))
      (if (Method.GET.matches(method)) once.retry(ClosedConnectionRetry.schedule) else once)
        .mapError {
          case message: String => message
          case e: Throwable    => failed(e)
        }
        // zio-http can take seconds to give up a connection it is still opening; the caller does not wait for that.
        .disconnect
        .timeoutFail(s"$method $url timed out after $timeout")(Duration.fromScala(timeout))
    }
  }
}

object ZioHttpCommonHttpClient {

  /** On the client that is provided. */
  val layer: URLayer[Client, CommonHttpClient] = ZLayer.derive[ZioHttpCommonHttpClient]

  /** On a [[verifyingClient]] of its own, closed when the layer is released.
    *
    * @param addresses
    *   which addresses it may connect to. The other party's metadata chooses its `jwks_uri`, so this keeps it from
    *   pointing a key fetch at this server's own network.
    */
  def live(addresses: OutgoingAddresses = OutgoingAddresses.PublicOnly): Layer[Throwable, CommonHttpClient] =
    verifyingClient(addresses = addresses) >>> layer
}
