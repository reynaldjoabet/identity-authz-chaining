package identitychaining.zio.http.server

import zio.ZIO
import zio.http.{Body, Request, Status}
import zio.test.{Spec, ZIOSpecDefault, assertTrue}

object HealthRoutesSpec extends ZIOSpecDefault {

  def spec: Spec[Any, Any] = suite("HealthRoutes")(
    test("live and ready answer UP") {
      ZIO
        .foreach(List("/health/live", "/health/ready")) { path =>
          ZIO.scoped(HealthRoutes.routes.runZIO(Request.get(path))).flatMap(r => r.body.asString.map((r.status, _)))
        }
        .map(all => assertTrue(all.forall((status, body) => status.code == 200 && body == """{"status":"UP"}""")))
    },
    test("nothing else is answered") {
      ZIO
        .scoped(HealthRoutes.routes.runZIO(Request.post("/health/live", Body.empty)))
        .map(r => assertTrue(r.status.code == Status.NotFound.code))
    }
  )
}
