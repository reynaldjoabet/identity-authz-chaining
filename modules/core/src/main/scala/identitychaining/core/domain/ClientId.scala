package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** An OAuth client identifier (RFC 6749 section 2.2). */
type ClientId = ClientId.T
object ClientId extends RefinedSubtype[String, Not[Blank]] {
  given CanEqual[T, T] = CanEqual.derived
}
