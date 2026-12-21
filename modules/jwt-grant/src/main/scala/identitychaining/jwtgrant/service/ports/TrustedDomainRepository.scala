package identitychaining.jwtgrant.service.ports

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain

/** The domains A whose JWT grants this AS accepts, looked up by the issuer of their AS.
  *
  * Back it with whatever holds the trust relationships;
  * [[identitychaining.jwtgrant.persistence.InMemoryTrustedDomainRepository]] is for domains fixed in configuration. An
  * issuer names at most one domain, so a grant matches exactly one.
  */
trait TrustedDomainRepository[F[_]] {

  /** The domain whose AS is `issuer`, or None if this AS does not trust it. */
  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]]
}
