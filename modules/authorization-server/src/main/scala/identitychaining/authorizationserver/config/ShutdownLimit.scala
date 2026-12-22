package identitychaining.authorizationserver.config

import scala.concurrent.duration.*

import identitychaining.core.domain.PositiveDuration

/** How long the whole shutdown may take after SIGTERM. Both effect libraries wait without a limit by default, so one
  * step that hangs would keep the process alive until it is killed.
  */
object ShutdownLimit {

  /** What requests in flight get to finish, after the drain. */
  val RequestsInFlight: PositiveDuration = PositiveDuration(20, SECONDS)

  /** For what is closed after the server, such as the HTTP client. */
  private val Rest: FiniteDuration = 3.seconds

  /** 28 seconds with the default drain, so less than the 30 Kubernetes waits. It reads `SHUTDOWN_DRAIN_SECONDS` itself,
    * because the limit is needed even if the process is stopped before the configuration is loaded.
    */
  def from(environment: Map[String, String]): FiniteDuration = {
    val drain = environment.get("SHUTDOWN_DRAIN_SECONDS").flatMap(ShutdownDrainSetting.parse(_).toOption)
    drain.getOrElse(ShutdownDrainSetting.Default) + RequestsInFlight + Rest
  }
}
