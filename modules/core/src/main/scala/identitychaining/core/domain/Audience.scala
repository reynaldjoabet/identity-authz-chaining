package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** The `audience` parameter of a token exchange request (RFC 8693 section 2.1): a logical name of the target, not
  * necessarily a URI.
  */
type Audience = Audience.T
object Audience extends RefinedSubtype[String, Not[Blank]] {
  given CanEqual[T, T] = CanEqual.derived
}
