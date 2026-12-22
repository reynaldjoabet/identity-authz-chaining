package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.numeric.Positive0
import scala.concurrent.duration.{Duration, FiniteDuration, TimeUnit}

// Iron checks only literals while compiling, and `30.seconds` is a method call. So the duration type takes the length
// and the unit apart, `PositiveDuration(30, SECONDS)`, and checks the length while compiling. A duration known only at
// run time, e.g. read from a config file, goes through `either`, so a bad setting fails at start-up.

/** A duration of zero or more (iron's `Positive0`), e.g. a clock skew, a timeout or a lifetime.
  *
  * Zero turns a clock skew or a cache off. It is accepted for a timeout or a lifetime too, where it makes every request
  * time out or every token expire at once.
  */
type PositiveDuration = PositiveDuration.T
object PositiveDuration extends RefinedSubtype[FiniteDuration, Positive0] {

  /** `PositiveDuration(30, SECONDS)`; `PositiveDuration(-1, SECONDS)` does not compile. The length must be a literal.
    */
  inline def apply(inline length: Long, unit: TimeUnit): PositiveDuration =
    inline if (length >= 0L) assume(FiniteDuration(length, unit))
    else compiletime.error("Should not be negative; use PositiveDuration.either for a value known only at run time")
}

/** Iron's `Positive0` (zero or more) for durations: iron defines it for numbers only. */
private[identitychaining] given positive0Duration: Constraint[FiniteDuration, Positive0] {
  override inline def test(inline value: FiniteDuration): Boolean = value >= Duration.Zero
  override inline def message: String                             = "Should not be negative"
}
