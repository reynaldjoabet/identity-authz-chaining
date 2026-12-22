package identitychaining.core.domain

import munit.FunSuite

import identitychaining.testkit.TestValues.*

class CredentialsSuite extends FunSuite {

  test("credentials do not print their value") {
    val secret = valid(ClientSecret.either("s3cr3t-value"))
    List(secret.toString, secret.hash.toString, valid(SubjectToken.either("s3cr3t-value")).toString).foreach { s =>
      assert(!s.contains("s3cr3t"), s)
    }
    assert(!identitychaining.core.domain.oauth.BasicCredentials("id", "s3cr3t").toString.contains("s3cr3t"))
  }

  test("credentials do not show their value inside other values") {
    // A case class's fields are printed and reachable through productIterator, so none of these is one.
    val all: List[Matchable] = List(
      valid(ClientSecret.either("s3cr3t.a.b")),
      valid(SubjectToken.either("s3cr3t.a.b")),
      valid(IssuedToken.either("s3cr3t.a.b")),
      valid(Assertion.either("s3cr3t.a.b"))
    )
    all.foreach { c =>
      assert(!Some(c).toString.contains("s3cr3t"), c)
      assert(!c.isInstanceOf[Product], c)
    }
  }

  test("credentials are equal by value") {
    val a = valid(SubjectToken.either("token-one"))
    assertEquals(a, valid(SubjectToken.either("token-one")))
    assertEquals(a.hashCode, valid(SubjectToken.either("token-one")).hashCode)
    assertNotEquals(a, valid(SubjectToken.either("token-two")))
    assertEquals(valid(Assertion.either("a.b.c")), valid(Assertion.either("a.b.c")))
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
}
