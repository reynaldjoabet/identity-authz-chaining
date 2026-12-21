package identitychaining.http.server

import cats.effect.IO
import cats.syntax.all.*
import munit.CatsEffectSuite
import org.http4s.implicits.*
import org.http4s.{Method, Request, Status}

class HealthRoutesSuite extends CatsEffectSuite {

  private val app = HealthRoutes[IO].orNotFound

  test("live and ready answer UP") {
    List(uri"/health/live", uri"/health/ready").traverse_ { uri =>
      app.run(Request[IO](Method.GET, uri)).flatMap { r =>
        assertEquals(r.status, Status.Ok)
        r.as[String].map(assertEquals(_, """{"status":"UP"}"""))
      }
    }
  }

  test("nothing else is answered") {
    app.run(Request[IO](Method.POST, uri"/health/live")).map(r => assertEquals(r.status, Status.NotFound))
  }
}
