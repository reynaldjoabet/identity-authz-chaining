package identitychaining.http.server

import scala.concurrent.duration.SECONDS
import zio.http.{Body, Request, Status}
import zio.test.{Spec, TestClock, ZIOSpecDefault, assertTrue}
import zio.{Task, ZIO, durationInt}

import identitychaining.core.domain.PositiveDuration

object HealthRoutesSpec extends ZIOSpecDefault {

  private def get(readiness: Readiness, path: String): Task[(Int, String)] =
    ZIO
      .scoped(HealthRoutes.routes(readiness).runZIO(Request.get(path)))
      .flatMap(r => r.body.asString.map((r.status.code, _)))

  def spec: Spec[Any, Any] = suite("HealthRoutes")(
    test("live and ready answer UP") {
      for {
        readiness <- Readiness.make
        live      <- get(readiness, "/health/live")
        ready     <- get(readiness, "/health/ready")
      } yield assertTrue(List(live, ready).forall(_ == (200, """{"status":"UP"}""")))
    },
    test("while draining, ready answers 503 at once and live still answers UP; the wait is as long as asked") {
      for {
        readiness <- Readiness.make
        draining  <- readiness.drain(PositiveDuration(5, SECONDS)).fork
        _         <- TestClock.adjust(4.seconds)
        live      <- get(readiness, "/health/live")
        ready     <- get(readiness, "/health/ready")
        early     <- draining.poll
        _         <- TestClock.adjust(1.second)
        _         <- draining.join
      } yield assertTrue(
        live == (200, """{"status":"UP"}"""),
        ready == (503, """{"status":"DRAINING"}"""),
        early.isEmpty
      )
    },
    test("nothing else is answered") {
      Readiness.make
        .flatMap(r => ZIO.scoped(HealthRoutes.routes(r).runZIO(Request.post("/health/live", Body.empty))))
        .map(r => assertTrue(r.status.code == Status.NotFound.code))
    }
  )
}
