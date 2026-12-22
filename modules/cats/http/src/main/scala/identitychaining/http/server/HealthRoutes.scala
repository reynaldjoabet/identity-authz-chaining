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
  *     configuration has been checked, and nothing it needs is checked on each request, so this is the same as live. A
  *     check of a shared store (a database, Redis) goes here when one is added.
  *
  * Both answer `{"status":"UP"}`, with no detail an outsider could use.
  */
object HealthRoutes {

  private given CanEqual[Method, Method] = CanEqual.derived

  def apply[F[_]: Monad]: HttpRoutes[F] = HttpRoutes.of[F] {
    case req if req.method == Method.GET && EndpointResponses.HealthPaths.contains(req.pathInfo.renderString) =>
      Response[F](Status.Ok)
        .withEntity(EndpointResponses.HealthUp)
        .withContentType(`Content-Type`(MediaType.application.json))
        .pure[F]
  }
}
