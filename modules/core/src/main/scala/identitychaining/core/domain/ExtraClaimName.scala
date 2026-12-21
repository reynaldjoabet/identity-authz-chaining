package identitychaining.core.domain

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** The name of a claim that claims transcription (RFC 10092 section 2.5) may copy from one token to another.
  *
  * The claims that say what a token is, whom it is for and how long it lives are excluded by the type: the AS that
  * signs the token sets them itself, so a copied claim can never replace them.
  */
type ExtraClaimName = ExtraClaimName.T
object ExtraClaimName
    extends RefinedSubtype[
      String,
      Not[Blank] &
        DescribedAs[
          Not[In[("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope", "client_id", "cnf", "act", "may_act")]],
          "Should not name a claim the issuing AS sets itself"
        ]
    ] {
  given CanEqual[T, T] = CanEqual.derived
}
