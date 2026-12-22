package identitychaining.jwtgrant.persistence

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.syntax.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.postgres.{Columns, UnreadableRow}

/** A row of `trusted_domain`, for the repositories of every database library. The fields are plain strings because
  * nothing has checked them yet: [[toDomain]] does.
  */
private[identitychaining] final case class TrustedDomainRow(
    id: String,
    issuer: String,
    jwks: Option[String],
    jwksUri: Option[String],
    issuerMetadata: Option[String],
    jwtType: Option[String],
    scopes: Option[List[String]],
    resources: Option[List[String]],
    copyClaims: List[String]
) {

  def toDomain: Either[UnreadableRow, TrustedDomain] =
    (for {
      domainId <- Columns.checked("id", id)(DomainId.either)
      issuerId <- Columns.checked("issuer", issuer)(IssuerId.either)
      keys     <- Columns.keySource(jwks, jwksUri, issuerMetadata)
      expected = jwtType.fold(ExpectedJwtType.Untyped)(ExpectedJwtType.Explicit(_))
      limit   <- scopes.traverseEither(Columns.checkedSet("scopes", _)(Scope.either))
      allowed <- resources.traverseEither(Columns.checkedSet("resources", _)(ResourceUri.either))
      claims  <- Columns.checkedSet("copy_claims", copyClaims)(ExtraClaimName.either)
    } yield TrustedDomain(domainId, issuerId, keys, expected, limit, allowed, claims)).left
      .map(e => UnreadableRow(s"trusted_domain $id: $e"))
}
