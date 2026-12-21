package identitychaining.model.jwtgrant

import identitychaining.model.*

/** What the access token allows. */
final case class GrantedAccess(
    subject: Subject,
    scope: Option[Set[Scope]],
    resource: Option[ResourceUri],
    claims: Map[ExtraClaimName, AnyRef]
)
