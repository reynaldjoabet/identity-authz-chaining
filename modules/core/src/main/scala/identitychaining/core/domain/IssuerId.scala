package identitychaining.core.domain

import io.github.iltotore.iron.*

/** The issuer identifier of an AS (RFC 8414 section 2). Compared to `iss` and `aud` by simple string comparison, so it
  * is kept exactly as written.
  */
type IssuerId = IssuerId.T
object IssuerId extends RefinedSubtype[String, IssuerUrlConstraint] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An issuer identifier: an https URL with no query or fragment (RFC 8414 section 2). */
final class IssuerUrlConstraint

object IssuerUrlConstraint {
  given Constraint[String, IssuerUrlConstraint] with {
    override inline def test(inline value: String): Boolean = UriChecks.https(value, allowQuery = false)
    override inline def message: String = "Should be an https URL with a host and no query or fragment"
  }
}
