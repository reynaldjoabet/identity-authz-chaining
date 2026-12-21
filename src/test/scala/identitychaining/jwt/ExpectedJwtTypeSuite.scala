package identitychaining.jwt

import munit.FunSuite

import identitychaining.jwt.ExpectedJwtType

class ExpectedJwtTypeSuite extends FunSuite {

  test("ExpectedJwtType compares typ as RFC 7515 section 4.1.9 says") {
    def header(t: Option[String]) = {
      val b = new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256)
      t.fold(b)(v => b.`type`(new com.nimbusds.jose.JOSEObjectType(v))).build()
    }
    assert(ExpectedJwtType.Untyped.accepts(header(None)))
    assert(ExpectedJwtType.Untyped.accepts(header(Some("jwt"))))
    assert(ExpectedJwtType.Untyped.accepts(header(Some("application/JWT"))))
    assert(!ExpectedJwtType.Untyped.accepts(header(Some("at+jwt"))))
    assert(ExpectedJwtType.Explicit("x+jwt").accepts(header(Some("application/X+JWT"))))
    assert(!ExpectedJwtType.Explicit("x+jwt").accepts(header(None)))
  }
}
