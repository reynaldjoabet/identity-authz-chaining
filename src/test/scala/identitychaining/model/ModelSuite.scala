package identitychaining.model

import munit.FunSuite

import identitychaining.jwt.{ExpectedType, SigningKey}
import identitychaining.testkit.Fixtures.*

class ModelSuite extends FunSuite {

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

  test("credentials do not print their value") {
    val secret = valid(ClientSecret.either("s3cr3t-value"))
    List(secret.toString, secret.hash.toString, valid(SubjectToken.either("s3cr3t-value")).toString).foreach { s =>
      assert(!s.contains("s3cr3t"), s)
    }
    assert(!identitychaining.oauth.BasicCredentials("id", "s3cr3t").toString.contains("s3cr3t"))
  }

  test("client secret hashes") {
    val secret = valid(ClientSecret.either("2YotnFZFEjr1zCsicMWpAA"))
    val other  = valid(ClientSecret.either("2YotnFZFEjr1zCsicMWpAB"))
    assert(secret.hash.matches(secret))
    assert(!secret.hash.matches(other))
    val hex = java.util.HexFormat
      .of()
      .formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(secret.value.getBytes("UTF-8")))
    assert(valid(ClientSecretHash.fromHex(hex)).matches(secret))
    assert(ClientSecretHash.fromHex("abc").isLeft)
  }

  test("Assertion is a compact JWS") {
    assert(Assertion.either("a.b.c").isRight)
    assert(Assertion.either("a.b").isLeft)
    assert(Assertion.either("a.b.c.d.e").isLeft)
  }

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

  test("SigningKey needs a private key with a kid") {
    assert(SigningKey.from(aKey).isRight)
    assert(SigningKey.from(aKey.toPublicJWK).isLeft)
    assert(SigningKey.from(new com.nimbusds.jose.jwk.ECKey.Builder(aKey).keyID(null).build()).isLeft)
  }
}
