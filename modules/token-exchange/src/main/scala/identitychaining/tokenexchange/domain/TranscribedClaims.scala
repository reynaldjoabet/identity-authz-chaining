package identitychaining.tokenexchange.domain

import identitychaining.core.domain.*

/** What goes into the JWT grant about the user (RFC 10092 section 2.5). */
final case class TranscribedClaims(subject: Subject, scope: Option[Set[Scope]], claims: Map[ExtraClaimName, AnyRef])
