package identitychaining.jwtgrant.persistence

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.postgres.{Columns, UnreadableRow}

/** A row of `trusted_domain`, for the repositories of every database library. Their codecs check each column.
  *
  * `jwtType` is a plain string because a `typ` has no rule here: a grant's must simply be the same.
  */
private[identitychaining] final case class TrustedDomainRow(
    id: DomainId,
    issuer: IssuerId,
    jwks: Option[VerificationKeys],
    jwksUri: Option[HttpsUrl],
    issuerMetadata: Option[IssuerId],
    jwtType: Option[String],
    scopes: Option[List[Scope]],
    resources: Option[List[ResourceUri]],
    copyClaims: List[ExtraClaimName]
) {
  def toDomain: Either[UnreadableRow, TrustedDomain] =
    Columns
      .keySource(jwks, jwksUri, issuerMetadata)
      .map { keys =>
        TrustedDomain(
          id,
          issuer,
          keys,
          jwtType.fold(ExpectedJwtType.Untyped)(ExpectedJwtType.Explicit(_)),
          scopes.map(_.toSet),
          resources.map(_.toSet),
          copyClaims.toSet
        )
      }
      .left
      .map(e => UnreadableRow(s"trusted_domain $id: $e"))
}
