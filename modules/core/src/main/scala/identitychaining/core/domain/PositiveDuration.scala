package identitychaining.core.domain

import io.github.iltotore.iron.*
import scala.concurrent.duration.{Duration, FiniteDuration, TimeUnit}

// Iron checks only literals while compiling, and `30.seconds` is a method call. So the duration types take the length
// and the unit apart, `PositiveDuration(30, SECONDS)`, and check the length while compiling. A duration known only at
// run time, e.g. read from a config file, goes through `either`, so a bad setting fails at start-up.

/** A duration longer than zero, e.g. a timeout or a lifetime. */
type PositiveDuration = PositiveDuration.T
object PositiveDuration extends RefinedSubtype[FiniteDuration, PositiveDurationConstraint] {

  /** `PositiveDuration(30, SECONDS)`; `PositiveDuration(0, SECONDS)` does not compile. The length must be a literal. */
  inline def apply(inline length: Long, unit: TimeUnit): PositiveDuration =
    inline if (length > 0L) assume(FiniteDuration(length, unit))
    else compiletime.error("Should be longer than zero; use PositiveDuration.either for a value known only at run time")
}

/** A duration longer than zero. */
final class PositiveDurationConstraint

object PositiveDurationConstraint {
  given Constraint[FiniteDuration, PositiveDurationConstraint] with {
    override inline def test(inline value: FiniteDuration): Boolean = value > Duration.Zero
    override inline def message: String                             = "Should be longer than zero"
  }
}
