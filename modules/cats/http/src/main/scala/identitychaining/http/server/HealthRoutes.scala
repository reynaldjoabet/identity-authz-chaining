package identitychaining.http.server

import cats.Monad
import cats.syntax.all.*
import org.http4s.headers.`Content-Type`
import org.http4s.{HttpRoutes, MediaType, Method, Response, Status}

import identitychaining.core.http.EndpointResponses

/** Liveness and readiness for the orchestrator (Kubernetes probes, a load balancer's health check).
  *
  *   - `GET /health/live`: the process is up and serving HTTP.
  *   - `GET /health/ready`: it may take traffic. The server only starts listening once every service is wired and the
  *     configuration has been checked, so this is so until it is told to stop: then it answers 503, and the load
  *     balancer sends new requests elsewhere while this server still answers (see [[Readiness]]). A check of a shared
  *     store (a database, Redis) goes here when one is added.
  *
  * They answer `{"status":"UP"}`, or `{"status":"DRAINING"}` with the 503: no detail an outsider could use.
  */
object HealthRoutes {

  private given CanEqual[Method, Method] = CanEqual.derived

  def apply[F[_]: Monad](readiness: Readiness[F]): HttpRoutes[F] = HttpRoutes.of[F] {
    case req if req.method == Method.GET && req.pathInfo.renderString == EndpointResponses.LivePath =>
      up.pure[F]
    case req if req.method == Method.GET && req.pathInfo.renderString == EndpointResponses.ReadyPath =>
      readiness.isReady.map(if (_) up else json(Status.ServiceUnavailable, EndpointResponses.HealthDraining))
  }

  private def up[F[_]]: Response[F] = json(Status.Ok, EndpointResponses.HealthUp)

  private def json[F[_]](status: Status, body: String): Response[F] =
    Response[F](status).withEntity(body).withContentType(`Content-Type`(MediaType.application.json))
}
