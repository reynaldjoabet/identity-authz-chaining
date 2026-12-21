package identitychaining.core.domain.oauth

import munit.FunSuite

class AccessTokenTypeSuite extends FunSuite {

  test("the values are compared without regard to case (RFC 6749 section 5.1)") {
    assert(AccessTokenType("bearer").sameAs(AccessTokenType.Bearer))
    assert(AccessTokenType("DPOP").sameAs(AccessTokenType.DPoP))
    assert(!AccessTokenType.DPoP.sameAs(AccessTokenType.Bearer))
  }

  test("a type name or an absolute URI, nothing else (RFC 6749 appendix A.13)") {
    assert(AccessTokenType.either("urn:example:token-type:x").isRight)
    assert(AccessTokenType.either("Bearer token").isLeft)
    assert(AccessTokenType.either("").isLeft)
  }
}
