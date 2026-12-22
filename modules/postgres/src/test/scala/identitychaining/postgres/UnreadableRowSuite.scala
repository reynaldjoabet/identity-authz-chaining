package identitychaining.postgres

import munit.FunSuite

import identitychaining.clientauth.persistence.RegisteredClientRow
import identitychaining.core.domain.*
import identitychaining.testkit.TestValues.valid

/** What a codec refuses, and the one rule that takes several columns. */
class UnreadableRowSuite extends FunSuite {
  private val url    = valid(HttpsUrl.either("https://a.example/jwks"))
  private val client = RegisteredClientRow(ClientId("client-a"), None, allowPost = false, None, Some(url), None)

  private def message(read: Either[UnreadableRow, Any]): String = read.fold(_.getMessage, _ => "read")

  test("a value that breaks the rule of its type is named") {
    assertEquals(Columns.refined[HttpsUrl]("https://a.example/jwks"), Right(url))
    assertEquals(
      Columns.refined[HttpsUrl]("http://a.example/jwks"),
      Left("http://a.example/jwks: Should be an https URL with a host and no fragment")
    )
    assert(Columns.refinedList[Scope](List("read", "a b")).left.exists(_.startsWith("a b: ")))
  }

  test("a jwks that is not a JWK Set is refused") {
    assertEquals(Columns.jwks("{}"), Left("Should be a JWK Set"))
  }

  test("no keys, and keys from two places, are refused with the name of the row") {
    val refused = "registered_client client-a: Should have exactly one of jwks, jwks_uri and issuer_metadata"
    assertEquals(message(client.toDomain), "read")
    assertEquals(message(client.copy(jwksUri = None).toDomain), refused)
    assertEquals(
      message(client.copy(issuerMetadata = Some(valid(IssuerId.either("https://a.example")))).toDomain),
      refused
    )
  }
}
