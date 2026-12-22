package identitychaining.authorizationserver.wiring

import zio.http.{Routes, Server}
import zio.{Duration, UIO, ZIO, ZLayer, durationInt}

import identitychaining.authorizationserver.config.ShutdownLimit

/** The HTTP server an authorization server runs on: zio-http (Netty), plain HTTP. TLS is ended in front of it (an
  * ingress or a load balancer), which is why the issuer and endpoint URLs are configured rather than taken from
  * requests.
  */
object HttpServer {

  /** Serves `routes` until interrupted, answering 404 to anything else. It then runs `beforeStop`, still serving, stops
    * accepting connections and gives requests in flight up to `shutdownTimeout` to finish.
    *
    * @param idleTimeout
    *   a connection on which nothing arrives for this long is closed, whether it is kept alive or in the middle of a
    *   request
    * @param onStart
    *   run with the port once the server listens; port 0 picks a free one
    */
  def serve(
      host: String,
      port: Int,
      routes: Routes[Any, Nothing],
      shutdownTimeout: Duration = Duration.fromScala(ShutdownLimit.RequestsInFlight),
      idleTimeout: Duration = 60.seconds,
      maxHeaderBytes: Int = 16 * 1024,
      beforeStop: UIO[Unit] = ZIO.unit
  )(onStart: Int => ZIO[Any, Nothing, Unit]): ZIO[Any, Throwable, Nothing] = {
    val config = Server.Config.default
      .binding(host, port)
      .idleTimeout(idleTimeout)
      .maxHeaderSize(maxHeaderBytes)
      .gracefulShutdownTimeout(shutdownTimeout)
      // The routes read a token request themselves and stop at their own limit.
      .enableRequestStreaming
    (Server.install(routes).flatMap(onStart) *> ZIO.never.onInterrupt(beforeStop))
      .provide(ZLayer.succeed(config), Server.live)
  }
}
