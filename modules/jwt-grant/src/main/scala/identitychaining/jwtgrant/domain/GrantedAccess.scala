package identitychaining.jwtgrant.domain

import identitychaining.core.domain.*

/** What the access token allows.
  *
  * @param resource
  *   the token's `aud`, which RFC 9068 section 2.2 requires
  */
final case class GrantedAccess(
    subject: Subject,
    scope: Option[Set[Scope]],
    resource: ResourceUri,
    claims: Map[ExtraClaimName, AnyRef]
)
