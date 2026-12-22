package identitychaining.tokenexchange.persistence

import identitychaining.core.domain.*
import identitychaining.core.syntax.*
import identitychaining.postgres.{Columns, UnreadableRow}
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain}

/** A row of the view `named_target_domain`, for the repositories of every database library. The fields are plain
  * strings because nothing has checked them yet: [[toDomain]] does.
  */
private[identitychaining] final case class TargetDomainRow(
    id: String,
    issuer: String,
    audienceTokenEndpoint: Option[String],
    allowedClients: Option[List[String]],
    scopes: Option[List[String]],
    forwardClaims: List[String],
    resources: List[String],
    audiences: List[String]
) {

  def toDomain: Either[UnreadableRow, TargetDomain] =
    (for {
      domainId <- Columns.checked("id", id)(DomainId.either)
      issuerId <- Columns.checked("issuer", issuer)(IssuerId.either)
      audience <- audienceTokenEndpoint
        .traverseEither(Columns.checked("audience_token_endpoint", _)(HttpsUrl.either))
        .map(_.fold(GrantAudience.Issuer)(GrantAudience.TokenEndpoint(_)))
      names   <- Columns.checkedSet("resource", resources)(ResourceUri.either)
      aliases <- Columns.checkedSet("audience", audiences)(Audience.either)
      clients <- allowedClients.traverseEither(Columns.checkedSet("allowed_clients", _)(ClientId.either))
      limit   <- scopes.traverseEither(Columns.checkedSet("scopes", _)(Scope.either))
      claims  <- Columns.checkedSet("forward_claims", forwardClaims)(ExtraClaimName.either)
    } yield TargetDomain(domainId, issuerId, audience, names, aliases, clients, limit, claims)).left
      .map(e => UnreadableRow(s"target_domain $id: $e"))
}
