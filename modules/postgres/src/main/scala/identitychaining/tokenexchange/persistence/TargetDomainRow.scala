package identitychaining.tokenexchange.persistence

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain}

/** A row of the view `named_target_domain`, for the repositories of every database library. Their codecs check each
  * column.
  */
private[identitychaining] final case class TargetDomainRow(
    id: DomainId,
    issuer: IssuerId,
    audienceTokenEndpoint: Option[HttpsUrl],
    allowedClients: Option[List[ClientId]],
    scopes: Option[List[Scope]],
    forwardClaims: List[ExtraClaimName],
    resources: List[ResourceUri],
    audiences: List[Audience]
) {
  def toDomain: TargetDomain =
    TargetDomain(
      id,
      issuer,
      audienceTokenEndpoint.fold(GrantAudience.Issuer)(GrantAudience.TokenEndpoint(_)),
      resources.toSet,
      audiences.toSet,
      allowedClients.map(_.toSet),
      scopes.map(_.toSet),
      forwardClaims.toSet
    )
}
