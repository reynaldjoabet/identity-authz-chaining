package identitychaining.http

import cats.effect.{Async, Resource}
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.ember.client.EmberClientBuilder
import scala.concurrent.duration.*

import identitychaining.model.{NonNegativeDuration, PositiveDuration}

/** The http4s Ember client this library uses when the caller gives none: for fetching other domains' metadata and keys
  * and for calling their token endpoints.
  *
  * Ember does not follow redirects, which is what these calls need: a redirect could move a key fetch to a host the
  * configuration never named. TLS uses the JVM's default trust store.
  */
object EmberClients {

  /** @param timeout
    *   how long one request may take in all, connecting included. The callers also apply their own timeout per call.
    * @param idleTimeInPool
    *   how long an unused connection is kept for the next request
    * @param maxTotal
    *   the most connections open at once, to all hosts together
    */
  def default[F[_]: Async: Network](
      timeout: PositiveDuration = PositiveDuration(10, SECONDS),
      idleTimeInPool: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
      maxTotal: Int = 64
  ): Resource[F, Client[F]] =
    EmberClientBuilder
      .default[F]
      .withTimeout(timeout)
      .withIdleConnectionTime(idleTimeInPool)
      .withMaxTotal(maxTotal)
      .build
}
