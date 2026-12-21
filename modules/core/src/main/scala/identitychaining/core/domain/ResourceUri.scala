package identitychaining.core.domain

import io.github.iltotore.iron.*

/** A resource indicator (RFC 8707): the `resource` parameter of a token request. */
type ResourceUri = ResourceUri.T
object ResourceUri extends RefinedSubtype[String, ResourceUriConstraint] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `resource` value: an absolute URI without a fragment (RFC 8707 section 2). */
final class ResourceUriConstraint

object ResourceUriConstraint {
  given Constraint[String, ResourceUriConstraint] with {
    override inline def test(inline value: String): Boolean = UriChecks.absoluteWithoutFragment(value)
    override inline def message: String                     = "Should be an absolute URI without a fragment"
  }
}
