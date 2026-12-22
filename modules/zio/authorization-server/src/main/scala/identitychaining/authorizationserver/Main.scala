package identitychaining.authorizationserver

import zio.logging.backend.SLF4J
import zio.{Duration, Runtime, ZIO, ZIOAppArgs, ZIOAppDefault, ZLayer}

import identitychaining.authorizationserver.config.{AppConfig, InvalidConfiguration, ShutdownLimit}
import identitychaining.authorizationserver.wiring.Application
import identitychaining.http.server.LogContext

/** The authorization server of one domain. It serves the token exchange that issues JWT authorization grants (RFC 10092
  * section 2.3, the domain A role), the access token request with such a grant (section 2.4, the domain B role), or
  * both, as its registrations file says.
  *
  * It serves until the process is told to stop (SIGTERM). A configuration that cannot be read or used is logged as one
  * line naming every problem, and the process exits with status 1, so a bad deployment fails at once rather than on the
  * first request.
  */
object Main extends ZIOAppDefault {

  /** Log lines go to SLF4J, and so to Logback, with their annotations as MDC. */
  override val bootstrap: ZLayer[ZIOAppArgs, Any, Any] = Runtime.removeDefaultLoggers >>> SLF4J.slf4j

  /** ZIO waits without a limit by default. */
  override def gracefulShutdownTimeout: Duration = Duration.fromScala(ShutdownLimit.from(sys.env))

  def run: ZIO[Any, Any, Any] =
    AppConfig.load
      .mapError(InvalidConfiguration(_))
      .flatMap(Application.server)
      .catchSome { case e: InvalidConfiguration =>
        (ZIO.logError("authorization-server cannot start") @@ LogContext.kv("problems" -> e.getMessage)) *>
          exit(zio.ExitCode.failure)
      }
}
