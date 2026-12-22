package identitychaining.authorizationserver.config

import ciris.{ConfigDecoder, ConfigKey}
import com.comcast.ip4s.Port
import munit.FunSuite

import identitychaining.authorizationserver.config.ConfigDecoders.given

import identitychaining.core.domain.jwt.SigningKey
import identitychaining.testkit.TestValues.*

class ConfigDecodersSuite extends FunSuite {

  private def decode[A](value: String)(using d: ConfigDecoder[String, A]): Either[String, A] =
    d.decode(Some(ConfigKey.env("SETTING")), value).left.map(_.messages.toList.mkString("; "))

  test("a private JWK is read as the signing key") {
    assertEquals(decode[SigningKey](aKey.toJSONString).map(_.keyId), Right(aKey.getKeyID))
  }

  test("a bad signing key is refused without repeating the value") {
    val secret = aKey.toPublicJWK.toJSONString
    val error  = decode[SigningKey](secret).left.toOption.getOrElse(fail("accepted a public key"))
    assert(error.contains("SETTING"), error)
    assert(!error.contains(aKey.getX.toString), error)
  }

  test("a port outside 0..65535 is refused") {
    assertEquals(decode[Port]("8080").map(_.value), Right(8080))
    assert(decode[Port]("70000").isLeft)
  }
}
