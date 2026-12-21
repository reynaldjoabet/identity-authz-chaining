package identitychaining.jwtgrant

/** A grant that passed every check, with the domain it came from. */
final case class ValidatedJwtAuthorizationGrant(domain: TrustedDomain, claims: JwtAuthorizationGrantClaims)
