package identitychaining.zio.core.inmemory

import java.time.Instant
import zio.ZIO
import zio.test.{Spec, ZIOSpecDefault, assertTrue}

import identitychaining.core.domain.*

object InMemoryReplayProtectionServiceSpec extends ZIOSpecDefault {

  private val now   = Instant.parse("2026-12-22T10:00:00Z")
  private val until = now.plusSeconds(60)

  def spec: Spec[Any, Any] = suite("InMemoryReplayProtectionService")(
    test("a jti is used once per namespace until it expires") {
      for {
        store   <- InMemoryReplayProtectionService.make
        first   <- store.firstUse("a", JwtId("1"), until, now)
        again   <- store.firstUse("a", JwtId("1"), until, now)
        other   <- store.firstUse("b", JwtId("1"), until, now)
        expired <- store.firstUse("a", JwtId("1"), until.plusSeconds(60), until)
      } yield assertTrue(first, !again, other, expired)
    },
    test("of many uses at the same time, one is the first") {
      for {
        store <- InMemoryReplayProtectionService.make
        uses  <- ZIO.foreachPar(List.fill(100)(()))(_ => store.firstUse("a", JwtId("1"), until, now))
      } yield assertTrue(uses.count(identity) == 1)
    }
  )
}
