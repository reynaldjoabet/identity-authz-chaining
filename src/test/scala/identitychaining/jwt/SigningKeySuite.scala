package identitychaining.jwt

import munit.FunSuite

import identitychaining.jwt.SigningKey
import identitychaining.testkit.TestValues.*

class SigningKeySuite extends FunSuite {

  test("SigningKey needs a private key with a kid") {
    assert(SigningKey.from(aKey).isRight)
    assert(SigningKey.from(aKey.toPublicJWK).isLeft)
    assert(SigningKey.from(new com.nimbusds.jose.jwk.ECKey.Builder(aKey).keyID(null).build()).isLeft)
  }
}
