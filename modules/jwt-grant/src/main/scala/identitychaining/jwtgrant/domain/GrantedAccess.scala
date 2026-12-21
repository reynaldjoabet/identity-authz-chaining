package identitychaining.jwtgrant.domain

import identitychaining.core.domain.*

/** What the access token allows. */
final case class GrantedAccess(
    subject: Subject,
    scope: Option[Set[Scope]],
    resource: Option[ResourceUri],
    claims: Map[ExtraClaimName, AnyRef]
)
