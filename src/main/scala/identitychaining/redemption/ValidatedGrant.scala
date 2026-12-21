package identitychaining.redemption

/** A grant that passed every check, with the domain it came from. */
final case class ValidatedGrant(domain: TrustedDomain, claims: GrantClaims)
