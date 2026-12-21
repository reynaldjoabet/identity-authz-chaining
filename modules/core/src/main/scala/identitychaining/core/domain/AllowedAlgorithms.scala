package identitychaining.core.domain

import com.nimbusds.jose.JWSAlgorithm
import io.github.iltotore.iron.*

/** The signing algorithms an AS accepts on a JWT from another party: at least one, all of them public-key. */
type AllowedAlgorithms = AllowedAlgorithms.T
object AllowedAlgorithms extends RefinedSubtype[Set[JWSAlgorithm], AsymmetricAlgorithmsConstraint] {

  /** The RS, PS and ES families. */
  val Asymmetric: Set[JWSAlgorithm] = Set(
    JWSAlgorithm.ES256,
    JWSAlgorithm.ES384,
    JWSAlgorithm.ES512,
    JWSAlgorithm.RS256,
    JWSAlgorithm.RS384,
    JWSAlgorithm.RS512,
    JWSAlgorithm.PS256,
    JWSAlgorithm.PS384,
    JWSAlgorithm.PS512
  )

  /** Every one of [[Asymmetric]], which meets the constraint by definition (a test checks it). */
  val all: AllowedAlgorithms = assume(Asymmetric)
}

/** At least one algorithm, and only public-key ones: an AS never shares a secret with another domain. */
final class AsymmetricAlgorithmsConstraint

object AsymmetricAlgorithmsConstraint {
  given Constraint[Set[JWSAlgorithm], AsymmetricAlgorithmsConstraint] with {
    override inline def test(inline value: Set[JWSAlgorithm]): Boolean =
      value.nonEmpty && value.subsetOf(AllowedAlgorithms.Asymmetric)
    override inline def message: String = "Should name at least one algorithm, and only RS, PS or ES ones"
  }
}
