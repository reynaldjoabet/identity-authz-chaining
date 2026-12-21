package identitychaining.http

import cats.effect.{Async, Resource}
import cats.syntax.all.*
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.ember.client.EmberClientBuilder
import org.http4s.headers.Accept
import org.http4s.{MediaType, Method, Request, Response, Uri}
import scala.concurrent.duration.*

import identitychaining.model.{HttpsUrl, NonNegativeDuration, PositiveDuration}

// Outgoing HTTP. Every call the library makes to another party goes through the two methods below: ChainingClient to the
// token endpoints, Discovery to metadata, and the key resolvers to JWK Sets.

/** The http4s Ember client the library uses when the caller gives none: `ChainingClient.ember`, `Discovery.ember` and
  * `KeyResolver.ember` each open one. To share one connection pool, open it once here and pass it to their constructors
  * that take a `Client`.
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
  */
def emberClient[F[_]: Async: Network](
    timeout: PositiveDuration = PositiveDuration(10, SECONDS),
    idleTimeInPool: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    maxTotal: Int = 64
): Resource[F, Client[F]] =
  EmberClientBuilder
    .default[F]
    .withTimeout(timeout)
    .withIdleConnectionTime(idleTimeInPool)
    .withMaxTotal(maxTotal)
    .build

/** Calls to other parties, bounded: each reads the whole body under a size limit and a timeout, and every failure, the
  * limits included, comes back as a message rather than an exception.
  *
  * Redirects are not followed unless the client does so: wrap it in http4s's `FollowRedirect` only if every hop is
  * trusted.
  */
extension [F[_]: Async](client: Client[F]) {

  /** A GET that must answer 200. */
  private[identitychaining] def boundedGet(
      url: HttpsUrl,
      maxBodyBytes: Int,
      timeout: FiniteDuration
  ): F[Either[String, Array[Byte]]] =
    client
      .boundedRequest(url, Method.GET, identity, maxBodyBytes, timeout)
      .map(_.flatMap {
        case (200, body) => Right(body)
        case (status, _) => Left(s"GET $url returned $status")
      })

  /** Any status, with the body. */
  private[identitychaining] def boundedRequest(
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
