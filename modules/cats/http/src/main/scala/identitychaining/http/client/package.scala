package identitychaining.http.client

import cats.effect.{Async, Resource}
import cats.syntax.all.*
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.ember.client.EmberClientBuilder
import org.http4s.headers.{Accept, Authorization}
import org.http4s.{MediaType, Method, Request, Response, Uri, UrlForm}
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.http.OutgoingAddresses

// Outgoing HTTP. Every call the library makes to another party goes through the two methods below: postForm for
// token requests, getJson for metadata and JWK Sets. Other modules call them through Http4sCommonHttpClient.

/** The http4s Ember client the library uses when the caller gives none: `Http4sCommonHttpClient.ember` and
  * `HttpKeyResolutionService.ember` each open one. To share one connection pool, open it once here and pass it to
  * `Http4sCommonHttpClient` and `HttpKeyResolutionService.make`.
  *
  * Ember does not follow redirects, which is what these calls need: a redirect could move a key fetch to a host the
  * configuration never named. TLS uses the JVM's default trust store.
  *
  * @param timeout
  *   how long one request may take in all, connecting included. The callers also apply their own timeout per call.
  * @param idleTimeInPool
  *   how long an unused connection is kept for the next request
  * @param maxTotal
  *   the most connections open at once, to all hosts together
  * @param addresses
  *   which addresses it may connect to (see [[OutgoingAddressMiddleware]])
  */
def emberClient[F[_]: {Async, Network}](
    timeout: PositiveDuration = PositiveDuration(10, SECONDS),
    idleTimeInPool: PositiveDuration = PositiveDuration(30, SECONDS),
    maxTotal: Int = 64,
    addresses: OutgoingAddresses = OutgoingAddresses.PublicOnly
): Resource[F, Client[F]] =
  EmberClientBuilder
    .default[F]
    .withTimeout(timeout)
    .withIdleConnectionTime(idleTimeInPool)
    .withMaxTotal(maxTotal)
    .build
    .map(OutgoingAddressMiddleware(addresses))

/** Calls to other parties. Each reads the whole body under a size limit and a timeout, asks for JSON, and returns every
  * failure, the limits included, as a message rather than an exception.
  *
  * Redirects are not followed unless the client does so: wrap it in http4s's `FollowRedirect` only if every hop is
  * trusted.
  */
extension [F[_]: Async](client: Client[F]) {

  /** GETs a JSON document, such as metadata or a JWK Set, and returns its body. Any status but 200 is an error. */
  private[client] def getJson(
      url: HttpsUrl,
      maxBodyBytes: Int,
      timeout: FiniteDuration
  ): F[Either[String, Array[Byte]]] =
    client
      .send(url, Method.GET, identity, maxBodyBytes, timeout)
      .map(_.flatMap {
        case (200, body) => Right(body)
        case (status, _) => Left(s"GET $url returned $status")
      })

  /** POSTs a form, such as a token request, and returns the status and the body whatever the status: an OAuth error
    * answers 400 or 401 with a JSON body (RFC 6749 section 5.2) that the caller reads.
    */
  private[client] def postForm(
      url: HttpsUrl,
      form: UrlForm,
      authorization: Option[Authorization],
      maxBodyBytes: Int,
      timeout: FiniteDuration
  ): F[Either[String, (Int, Array[Byte])]] =
    client.send(
      url,
      Method.POST,
      r => authorization.fold(r)(h => r.putHeaders(h)).withEntity(form),
      maxBodyBytes,
      timeout
    )

  private def send(
      url: HttpsUrl,
      method: Method,
      build: Request[F] => Request[F],
      maxBodyBytes: Int,
      timeout: FiniteDuration
  ): F[Either[String, (Int, Array[Byte])]] = {
    def read(resp: Response[F]): F[Either[String, (Int, Array[Byte])]] =
      resp.body.take(maxBodyBytes + 1L).compile.to(Array).map { bytes =>
        if (bytes.length > maxBodyBytes) s"$method $url: response too large".asLeft[(Int, Array[Byte])]
        else (resp.status.code, bytes).asRight[String]
      }

    Uri.fromString(url) match {
      case Left(e)    => s"bad URL $url: ${e.message}".asLeft[(Int, Array[Byte])].pure[F]
      case Right(uri) =>
        val req = build(Request[F](method, uri).putHeaders(Accept(MediaType.application.json)))
        Async[F]
          .timeoutTo(
            client.run(req).use(read),
            timeout,
            s"$method $url timed out after $timeout".asLeft[(Int, Array[Byte])].pure[F]
          )
          .handleError(e => s"$method $url failed: ${e.getMessage}".asLeft[(Int, Array[Byte])])
    }
  }
}
