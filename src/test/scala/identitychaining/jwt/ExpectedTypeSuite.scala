package identitychaining.jwt

import munit.FunSuite

import identitychaining.jwt.ExpectedType

class ExpectedTypeSuite extends FunSuite {

  test("ExpectedType compares typ as RFC 7515 section 4.1.9 says") {
    def header(t: Option[String]) = {
      val b = new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256)
      t.fold(b)(v => b.`type`(new com.nimbusds.jose.JOSEObjectType(v))).build()
    }
    assert(ExpectedType.Untyped.accepts(header(None)))
    assert(ExpectedType.Untyped.accepts(header(Some("jwt"))))
    assert(ExpectedType.Untyped.accepts(header(Some("application/JWT"))))
    assert(!ExpectedType.Untyped.accepts(header(Some("at+jwt"))))
    assert(ExpectedType.Explicit("x+jwt").accepts(header(Some("application/X+JWT"))))
    assert(!ExpectedType.Explicit("x+jwt").accepts(header(None)))
  }
}
