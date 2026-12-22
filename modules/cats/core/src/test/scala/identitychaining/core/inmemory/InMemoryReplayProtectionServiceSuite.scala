package identitychaining.core.inmemory

import cats.effect.IO
import cats.syntax.all.*
import java.time.Instant
import munit.CatsEffectSuite

import identitychaining.core.domain.*

class InMemoryReplayProtectionServiceSuite extends CatsEffectSuite {

  test("ReplayProtectionService forgets a jti once it would be refused as expired") {
    val now = Instant.now()
    val jti = JwtId("j-1")
    InMemoryReplayProtectionService.make[IO].flatMap { g =>
      (
        g.firstUse("a", jti, now.plusSeconds(10), now),
        g.firstUse("a", jti, now.plusSeconds(10), now),
        g.firstUse("b", jti, now.plusSeconds(10), now),
        g.firstUse("a", jti, now.plusSeconds(30), now.plusSeconds(11))
      ).tupled.map(r => assertEquals(r, (true, false, true, true)))
    }
  }
}
