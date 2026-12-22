package identitychaining.authorizationserver

import cats.effect.unsafe.IORuntimeConfig
import cats.effect.{ExitCode, IO, IOApp}
import org.typelevel.log4cats.LoggerFactory
import org.typelevel.log4cats.slf4j.Slf4jFactory

import identitychaining.authorizationserver.config.{AppConfig, ShutdownLimit}
import identitychaining.authorizationserver.wiring.{Application, ServerLauncher}

/** The authorization server of one domain. It serves the token exchange that issues JWT authorization grants (RFC 10092
  * section 2.3, the domain A role), the access token request with such a grant (section 2.4, the domain B role), or
  * both, as its registrations file says.
  */
object Main extends IOApp {

  private given LoggerFactory[IO] = Slf4jFactory.create[IO]

  /** Cats Effect waits without a limit by default. */
  override protected def runtimeConfig: IORuntimeConfig =
    super.runtimeConfig.copy(shutdownHookTimeout = ShutdownLimit.from(sys.env))

  def run(args: List[String]): IO[ExitCode] =
    ServerLauncher.run("authorization-server", AppConfig.fromEnv)(Application.server[IO])
}
