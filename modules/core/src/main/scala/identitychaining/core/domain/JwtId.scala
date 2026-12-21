package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** A `jti`: unique per issuer. */
type JwtId = JwtId.T
object JwtId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}
