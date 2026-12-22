package identitychaining.http.server

import cats.effect.IO
import munit.CatsEffectSuite
import org.http4s.implicits.*
import org.http4s.{Method, Request, Status, Uri}
import scala.concurrent.duration.*

import identitychaining.core.domain.PositiveDuration

class HealthRoutesSuite extends CatsEffectSuite {

  private def get(readiness: Readiness[IO], uri: Uri): IO[(Int, String)] =
    HealthRoutes[IO](readiness).orNotFound
      .run(Request[IO](Method.GET, uri))
      .flatMap(r => r.as[String].map((r.status.code, _)))

  test("live and ready answer UP") {
    for {
      readiness <- Readiness.make[IO]
      live      <- get(readiness, uri"/health/live")
      ready     <- get(readiness, uri"/health/ready")
    } yield assertEquals(List(live, ready), List.fill(2)((200, """{"status":"UP"}""")))
  }

  test("while draining, ready answers 503 at once and live still answers UP; the wait is as long as asked") {
    val delay = PositiveDuration(300, MILLISECONDS)
    for {
      readiness <- Readiness.make[IO]
      draining  <- readiness.drain(delay).timed.start
      _         <- (IO.sleep(5.millis) *> readiness.isReady).iterateUntil(ready => !ready)
      live      <- get(readiness, uri"/health/live")
      ready     <- get(readiness, uri"/health/ready")
      waited    <- draining.joinWithNever.map(_._1)
    } yield {
      assertEquals(live, (200, """{"status":"UP"}"""))
      assertEquals(ready, (503, """{"status":"DRAINING"}"""))
      assert(waited >= delay, waited)
    }
  }

  test("nothing else is answered") {
    Readiness
      .make[IO]
      .flatMap(HealthRoutes[IO](_).orNotFound.run(Request[IO](Method.POST, uri"/health/live")))
      .map(r => assertEquals(r.status, Status.NotFound))
  }
}
