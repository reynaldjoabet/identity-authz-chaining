package identitychaining.zio.authorizationserver

import zio.logging.backend.SLF4J
import zio.{Runtime, ZIO, ZIOAppArgs, ZIOAppDefault, ZLayer}

import identitychaining.authorizationserver.config.InvalidConfiguration
import identitychaining.zio.authorizationserver.config.AppConfig
import identitychaining.zio.authorizationserver.wiring.Application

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

  def run: ZIO[Any, Any, Any] =
    AppConfig.load
      .mapError(InvalidConfiguration(_))
      .flatMap(Application.server)
      .catchSome { case e: InvalidConfiguration =>
        ZIO.logError(s"authorization-server cannot start: ${e.getMessage}") *> exit(zio.ExitCode.failure)
      }
}
