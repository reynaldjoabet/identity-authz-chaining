package identitychaining.postgres

import munit.FunSuite

import identitychaining.clientauth.persistence.RegisteredClientRow
import identitychaining.jwtgrant.persistence.TrustedDomainRow
import identitychaining.tokenexchange.persistence.TargetDomainRow

/** Rows that the constraints of the tables let through, but the domain types do not. */
class UnreadableRowSuite extends FunSuite {

  private val client =
    RegisteredClientRow("client-a", None, allowPost = false, None, Some("https://a.example/jwks"), None)
  private val target =
    TargetDomainRow("b", "https://as.b.example", None, None, None, Nil, List("https://api.b.example/"), Nil)
  private val trusted =
    TrustedDomainRow("a", "https://as.a.example", None, Some("https://as.a.example/jwks"), None, None, None, None, Nil)

  private def message(read: Either[UnreadableRow, Any]): String = read.fold(_.getMessage, _ => "read")

  test("the rows these tests start from can be read") {
    assertEquals(List(client.toDomain, target.toDomain, trusted.toDomain).map(message(_)), List.fill(3)("read"))
  }

  test("the error names the table, the row and the column") {
    assertEquals(
      message(client.copy(jwksUri = Some("http://a.example/jwks")).toDomain),
      "registered_client client-a: jwks_uri http://a.example/jwks: Should be an https URL with a host and no fragment"
    )
    assert(message(target.copy(scopes = Some(List("a b"))).toDomain).startsWith("target_domain b: scopes a b: "))
    assert(message(trusted.copy(copyClaims = List("sub")).toDomain).startsWith("trusted_domain a: copy_claims sub: "))
  }

  test("no keys, keys from two places, and a jwks that is not a JWK Set are refused") {
    assert(client.copy(jwksUri = None).toDomain.isLeft)
    assert(client.copy(issuerMetadata = Some("https://a.example")).toDomain.isLeft)
    assertEquals(
      message(client.copy(jwks = Some("{}"), jwksUri = None).toDomain),
      "registered_client client-a: jwks: Should be a JWK Set"
    )
  }
}
