package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** A positive byte count. */
type ByteLimit = ByteLimit.T
object ByteLimit extends RefinedSubtype[Int, Positive] {
  given CanEqual[T, T] = CanEqual.derived
}
