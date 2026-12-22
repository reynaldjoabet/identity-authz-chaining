package identitychaining.http.server

import zio.{Duration, Ref, UIO, ZIO}

import identitychaining.core.domain.PositiveDuration

/** Whether this server should get new requests, which `/health/ready` tells the load balancer.
  *
  * A load balancer learns that a server is stopping only from its next check. A server that stops listening at once
  * therefore refuses the requests sent to it in between; [[drain]] is the time for them.
  */
final class Readiness private (ready: Ref[Boolean]) {

  def isReady: UIO[Boolean] = ready.get

  /** Answers "not ready" from now on, and waits `delay` while the server goes on answering. Run it before the server
    * stops.
    */
  def drain(delay: PositiveDuration): UIO[Unit] = ready.set(false) *> ZIO.sleep(Duration.fromScala(delay))
}

object Readiness {
  val make: UIO[Readiness] = Ref.make(true).map(Readiness(_))
}
