package identitychaining.authorizationserver.wiring

import cats.effect.{ExitCode, IO, Resource}
import ciris.{ConfigException, ConfigValue, Effect}
import org.http4s.server.Server
import org.typelevel.log4cats.LoggerFactory

import identitychaining.authorizationserver.config.InvalidConfiguration

/** Starts an authorization server app: reads its configuration, builds the server, and serves until the process is told
  * to stop (SIGTERM), when the server finishes the requests in flight and releases what it opened.
  *
  * A configuration that cannot be read or used is logged as one line naming every problem, and the process exits with
  * status 1, so a bad deployment fails at once rather than on the first request.
  */
object ServerLauncher {

  def run[C](name: String, config: ConfigValue[Effect, C])(server: C => Resource[IO, Server])(using
      LoggerFactory[IO]
  ): IO[ExitCode] = {
    val logger = LoggerFactory[IO].getLoggerFromName(name)
    config
      .load[IO]
      .flatMap(c => server(c).evalTap(s => logger.info(s"$name listening on ${s.address}")).useForever)
      .as(ExitCode.Success)
      .recoverWith {
        case e: ConfigException      => logger.error(s"$name cannot start: ${e.getMessage}").as(ExitCode.Error)
        case e: InvalidConfiguration => logger.error(s"$name cannot start: ${e.getMessage}").as(ExitCode.Error)
      }
  }
}
