package identitychaining.model

import munit.FunSuite

import identitychaining.model.*
import identitychaining.testkit.TestValues.*

class RefinedTypesSuite extends FunSuite {

  test("AllowedAlgorithms.all meets its own constraint") {
    assert(AllowedAlgorithms.either(AllowedAlgorithms.Asymmetric).isRight)
    assert(AllowedAlgorithms.either(Set(com.nimbusds.jose.JWSAlgorithm.HS256)).isLeft)
  }

  test("literals are checked while compiling") {
    assert(compileErrors("""ExtraClaimName("sub")""").nonEmpty)
    assert(compileErrors("""DomainId("a/b")""").nonEmpty)
    assert(compileErrors("""PositiveDuration(0, scala.concurrent.duration.SECONDS)""").nonEmpty)
    assertEquals(compileErrors("""ExtraClaimName("email")"""), "")
  }

  test("scope parse and render") {
    assertEquals(Scope.parse("write  read"), Right(scopes("read", "write")))
    assert(Scope.parse(" ").isLeft)
    assert(Scope.parse("a\"b").isLeft)
    assertEquals(Scope.render(scopes("write", "read")), "read write")
  }
}
