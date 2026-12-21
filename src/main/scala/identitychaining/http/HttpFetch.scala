package identitychaining.http

import cats.effect.Async
import cats.syntax.all.*
import org.http4s.client.Client
import org.http4s.headers.Accept
import org.http4s.{MediaType, Method, Request, Response, Uri}
import scala.concurrent.duration.FiniteDuration

import identitychaining.model.HttpsUrl

/** Outgoing HTTP calls that read a whole body, under a size limit and a timeout, and turn every failure into a message.
  *
  * Redirects are not followed unless the given client does so: wrap it in http4s's `FollowRedirect` only if every hop
  * is trusted.
  */
private[identitychaining] final class HttpFetch[F[_]: Async](
    client: Client[F],
    maxBodyBytes: Int,
    timeout: FiniteDuration
) {

  /** A GET that must answer 200. */
  def get(url: HttpsUrl): F[Either[String, Array[Byte]]] =
    request(url, Method.GET, identity).map(_.flatMap {
      case (200, body) => Right(body)
      case (status, _) => Left(s"GET $url returned $status")
    })

  /** Any status, with the body. */
  def request(
      url: HttpsUrl,
      method: Method,
      build: Request[F] => Request[F]
  ): F[Either[String, (Int, Array[Byte])]] =
    Uri.fromString(url) match {
      case Left(e)    => s"bad URL $url: ${e.message}".asLeft[(Int, Array[Byte])].pure[F]
      case Right(uri) =>
        val req = build(Request[F](method, uri).putHeaders(Accept(MediaType.application.json)))
        Async[F]
          .timeoutTo(
            client.run(req).use(read(url, method, _)),
            timeout,
            s"$method $url timed out after $timeout".asLeft[(Int, Array[Byte])].pure[F]
          )
          .handleError(e => s"$method $url failed: ${e.getMessage}".asLeft[(Int, Array[Byte])])
    }

  private def read(url: HttpsUrl, method: Method, resp: Response[F]): F[Either[String, (Int, Array[Byte])]] =
    resp.body.take(maxBodyBytes + 1L).compile.to(Array).map { bytes =>
      if (bytes.length > maxBodyBytes) s"$method $url: response too large".asLeft[(Int, Array[Byte])]
      else (resp.status.code, bytes).asRight[String]
    }
}
