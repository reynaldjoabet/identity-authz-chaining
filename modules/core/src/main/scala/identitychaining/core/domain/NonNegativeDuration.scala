package identitychaining.core.domain

import io.github.iltotore.iron.*
import scala.concurrent.duration.{Duration, FiniteDuration, TimeUnit}

// The length and the unit are taken apart so the length can be checked while compiling: see PositiveDuration.

/** A duration of zero or more, e.g. a clock skew or a cache lifetime, where zero turns it off. */
type NonNegativeDuration = NonNegativeDuration.T
object NonNegativeDuration extends RefinedSubtype[FiniteDuration, NonNegativeDurationConstraint] {

  /** `NonNegativeDuration(30, SECONDS)`; `NonNegativeDuration(-1, SECONDS)` does not compile. The length must be a
    * literal.
    */
  inline def apply(inline length: Long, unit: TimeUnit): NonNegativeDuration =
    inline if (length >= 0L) assume(FiniteDuration(length, unit))
    else compiletime.error("Should not be negative; use NonNegativeDuration.either for a value known only at run time")
}

/** A duration of zero or more. */
final class NonNegativeDurationConstraint

object NonNegativeDurationConstraint {
  given Constraint[FiniteDuration, NonNegativeDurationConstraint] with {
    override inline def test(inline value: FiniteDuration): Boolean = value >= Duration.Zero
    override inline def message: String                             = "Should not be negative"
  }
}
