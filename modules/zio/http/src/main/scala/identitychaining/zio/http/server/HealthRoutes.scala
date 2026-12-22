package identitychaining.zio.http.server

import zio.http.{Handler, Method, Response, Routes}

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

  val routes: Routes[Any, Nothing] = Routes.fromIterable(
    EndpointResponses.HealthPaths.map(path =>
      Method.GET / path -> Handler.succeed(Response.json(EndpointResponses.HealthUp))
    )
  )
}
