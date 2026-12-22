package identitychaining.http.server

import zio.http.{Method, Response, Routes, Status, handler}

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

  def routes(readiness: Readiness): Routes[Any, Nothing] = Routes(
    Method.GET / EndpointResponses.LivePath  -> handler(up),
    Method.GET / EndpointResponses.ReadyPath -> handler(
      readiness.isReady.map(
        if (_) up else Response.json(EndpointResponses.HealthDraining).status(Status.ServiceUnavailable)
      )
    )
  )

  private val up: Response = Response.json(EndpointResponses.HealthUp)
}
