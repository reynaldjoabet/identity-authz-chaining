package identitychaining.testkit

import java.sql.Connection

import identitychaining.core.domain.*
import identitychaining.testkit.TestValues.valid

/** Rows that the constraints of the tables let through, but the domain types do not. */
object BrokenRows {
  val client: ClientId      = ClientId("broken")
  val resource: ResourceUri = valid(ResourceUri.either("https://api.broken.example/"))

  /** Its `jwks_uri` is not https. */
  def insertClient(connection: Connection): Unit =
    RegistrationRows.update(
      "INSERT INTO registered_client (client_id, jwks_uri) VALUES ('broken', 'http://a.example/jwks')"
    )(connection)

  /** One of its scopes has a space. */
  def insertTarget(connection: Connection): Unit = {
    RegistrationRows.update(
      "INSERT INTO target_domain (id, issuer, scopes) VALUES ('broken', 'https://as.example', '{read,a b}')"
    )(connection)
    RegistrationRows.update(
      s"INSERT INTO target_domain_resource (resource, domain_id) VALUES ('$resource', 'broken')"
    )(connection)
  }

  /** What went wrong, wherever the library put it. */
  def explains(error: Throwable, rule: String): Boolean =
    Iterator
      .iterate(Option(error))(_.flatMap(e => Option(e.getCause)))
      .takeWhile(_.nonEmpty)
      .flatten
      .exists(_.toString.contains(rule))

  val UrlRule: String   = "Should be an https URL with a host and no fragment"
  val ScopeRule: String = "a b: "
}
