package identitychaining.core.domain

import io.github.iltotore.iron.*

/** An https URL, e.g. a token endpoint or a JWK Set URL. */
type HttpsUrl = HttpsUrl.T
object HttpsUrl extends RefinedSubtype[String, HttpsUrlConstraint] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An https URL with a host and no fragment. */
final class HttpsUrlConstraint

object HttpsUrlConstraint {
  given Constraint[String, HttpsUrlConstraint] with {
    override inline def test(inline value: String): Boolean = UriChecks.https(value, allowQuery = true)
    override inline def message: String                     = "Should be an https URL with a host and no fragment"
  }
}
