package identitychaining.authorizationserver.config

import scala.concurrent.duration.*

import identitychaining.core.domain.PositiveDuration

/** The `SHUTDOWN_DRAIN_SECONDS` setting: how long a server that was told to stop goes on answering while
  * `/health/ready` says 503. Longer than the load balancer takes to notice; with the 20 seconds requests in flight get
  * after it, shorter than the orchestrator waits before it kills the process (Kubernetes: 30 seconds).
  */
object ShutdownDrainSetting {

  val Default: PositiveDuration = PositiveDuration(5, SECONDS)

  private val MaxSeconds = 300

  def parse(s: String): Either[String, PositiveDuration] =
    s.toIntOption
      .filter(_ <= MaxSeconds)
      .toRight(())
      .flatMap(n => PositiveDuration.either(n.seconds).left.map(_ => ()))
      .left
      .map(_ => s"Should be a whole number of seconds from 0 to $MaxSeconds")
}
