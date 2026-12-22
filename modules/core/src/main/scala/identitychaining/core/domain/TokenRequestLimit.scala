package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** How many token requests are answered at the same time. */
type TokenRequestLimit = TokenRequestLimit.T
object TokenRequestLimit extends RefinedSubtype[Int, Positive] {
  given CanEqual[T, T] = CanEqual.derived
}
