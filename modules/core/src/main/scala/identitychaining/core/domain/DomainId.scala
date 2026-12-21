package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** The local name of another trust domain, as this AS knows it: a target domain B at the AS of A, a trusted domain A at
  * the AS of B. It has no `/`, because a subject can be namespaced as `<domain>/<sub>`: with the first `/` always
  * ending the domain, two users never share a name.
  */
type DomainId = DomainId.T
object DomainId extends RefinedSubtype[String, Not[Blank] & DescribedAs[Match["[^/]+"], "Should not contain a slash"]] {
  given CanEqual[T, T] = CanEqual.derived
}
