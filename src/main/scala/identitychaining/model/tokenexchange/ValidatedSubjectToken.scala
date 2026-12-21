package identitychaining.model.tokenexchange

import java.time.Instant

import identitychaining.model.*

/** A `subject_token` that checked out: who the user is in domain A, and what the token allows. */
final case class ValidatedSubjectToken(
    subject: Subject,
    scope: Option[Set[Scope]],
    expiresAt: Option[Instant],
    claims: Map[ExtraClaimName, AnyRef] = Map.empty
)
