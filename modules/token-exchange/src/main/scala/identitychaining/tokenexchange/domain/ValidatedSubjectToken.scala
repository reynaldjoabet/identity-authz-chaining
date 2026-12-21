package identitychaining.tokenexchange.domain

import java.time.Instant

import identitychaining.core.domain.*

/** A `subject_token` that checked out: who the user is in domain A, and what the token allows. */
final case class ValidatedSubjectToken(
    subject: Subject,
    scope: Option[Set[Scope]],
    expiresAt: Option[Instant],
    claims: Map[ExtraClaimName, AnyRef] = Map.empty
)
