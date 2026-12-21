package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** A `sub`: who the user is, as one domain knows them. Opaque, compared case-sensitively. */
type Subject = Subject.T
object Subject extends RefinedSubtype[String, Not[Blank]] {
  given CanEqual[T, T] = CanEqual.derived
}
