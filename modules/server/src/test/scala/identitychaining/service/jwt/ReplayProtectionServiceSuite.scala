package identitychaining.service.jwt

import cats.effect.IO
import cats.syntax.all.*
import java.time.Instant
import munit.CatsEffectSuite

import identitychaining.model.*

class ReplayProtectionServiceSuite extends CatsEffectSuite {

  test("ReplayProtectionService forgets a jti once it would be refused as expired") {
    val now = Instant.now()
    val jti = JwtId("j-1")
    ReplayProtectionService.inMemory[IO].flatMap { g =>
      (
        g.firstUse("a", jti, now.plusSeconds(10), now),
        g.firstUse("a", jti, now.plusSeconds(10), now),
        g.firstUse("b", jti, now.plusSeconds(10), now),
        g.firstUse("a", jti, now.plusSeconds(30), now.plusSeconds(11))
      ).tupled.map(r => assertEquals(r, (true, false, true, true)))
    }
  }
}
