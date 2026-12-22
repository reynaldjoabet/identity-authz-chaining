package identitychaining.core.domain

import munit.FunSuite
import scala.concurrent.duration.*

import identitychaining.testkit.TestValues.*

class RefinedTypesSuite extends FunSuite {

  test("AllowedAlgorithms.all meets its own constraint") {
    assert(AllowedAlgorithms.either(AllowedAlgorithms.Asymmetric).isRight)
    assert(AllowedAlgorithms.either(Set(com.nimbusds.jose.JWSAlgorithm.HS256)).isLeft)
  }

  test("literals are checked while compiling") {
    assert(compileErrors("""ExtraClaimName("sub")""").nonEmpty)
    assert(compileErrors("""DomainId("a/b")""").nonEmpty)
    assert(
      compileErrors("""PositiveDuration(-1, scala.concurrent.duration.SECONDS)""").contains("Should not be negative")
    )
    assertEquals(compileErrors("""ExtraClaimName("email")"""), "")
  }

  test("a duration is zero or more, also when it is known only at run time") {
    assertEquals(PositiveDuration(0, SECONDS): FiniteDuration, Duration.Zero)
    assert(PositiveDuration.either(Duration.Zero).isRight)
    assert(PositiveDuration.either(-(1.milli)).isLeft)
  }

  test("scope parse and render") {
    assertEquals(Scope.parse("write  read"), Right(scopes("read", "write")))
    assert(Scope.parse(" ").isLeft)
    assert(Scope.parse("a\"b").isLeft)
    assertEquals(Scope.render(scopes("write", "read")), "read write")
  }
}
