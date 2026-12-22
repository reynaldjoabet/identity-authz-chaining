package identitychaining.http.server

import cats.effect.{Ref, Temporal}
import cats.syntax.all.*

import identitychaining.core.domain.PositiveDuration

/** Whether this server should get new requests, which `/health/ready` tells the load balancer.
  *
  * A load balancer learns that a server is stopping only from its next check. A server that stops listening at once
  * therefore refuses the requests sent to it in between; [[drain]] is the time for them.
  */
final class Readiness[F[_]: Temporal] private (ready: Ref[F, Boolean]) {

  def isReady: F[Boolean] = ready.get

  /** Answers "not ready" from now on, and waits `delay` while the server goes on answering. Run it before the server
    * stops.
    */
  def drain(delay: PositiveDuration): F[Unit] = ready.set(false) *> Temporal[F].sleep(delay)
}

object Readiness {
  def make[F[_]: Temporal]: F[Readiness[F]] = Ref.of[F, Boolean](true).map(ready => Readiness[F](ready))
}
