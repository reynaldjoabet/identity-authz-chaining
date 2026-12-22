package identitychaining.authorizationserver.wiring

import cats.effect.{Async, Resource}
import com.comcast.ip4s.{Host, Port}
import fs2.io.net.Network
import org.http4s.HttpRoutes
import org.http4s.ember.server.EmberServerBuilder
import org.http4s.server.Server
import org.typelevel.log4cats.LoggerFactory
import scala.concurrent.duration.*

/** The HTTP server an authorization server runs on: http4s Ember, plain HTTP. TLS is ended in front of it (an ingress
  * or a load balancer), which is why the issuer and endpoint URLs are configured rather than taken from requests.
  */
object HttpServer {

  /** Serves `routes`, answering 404 to anything else. On shutdown it stops accepting connections and gives requests in
    * flight up to `shutdownTimeout` to finish.
    *
    * @param idleTimeout
    *   a kept-alive connection with no request for this long is closed
    * @param requestHeaderReceiveTimeout
    *   a client must send its request headers within this, so slow clients cannot hold connections open
    */
  def ember[F[_]: {Async, Network, LoggerFactory}](
      host: Host,
      port: Port,
      routes: HttpRoutes[F],
      shutdownTimeout: FiniteDuration = 20.seconds,
      idleTimeout: FiniteDuration = 60.seconds,
      requestHeaderReceiveTimeout: FiniteDuration = 5.seconds,
      maxHeaderBytes: Int = 16 * 1024
  ): Resource[F, Server] =
    EmberServerBuilder
      .default[F]
      .withHost(host)
      .withPort(port)
      .withHttpApp(routes.orNotFound)
      .withShutdownTimeout(shutdownTimeout)
      .withIdleTimeout(idleTimeout)
      .withRequestHeaderReceiveTimeout(requestHeaderReceiveTimeout)
      .withMaxHeaderSize(maxHeaderBytes)
      .withLogger(LoggerFactory[F].getLoggerFromName("identitychaining.authorizationserver.wiring.HttpServer"))
      .build
}
