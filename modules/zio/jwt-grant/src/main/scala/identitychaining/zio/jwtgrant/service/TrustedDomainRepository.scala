package identitychaining.zio.jwtgrant.service

import zio.UIO

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain

/** The domains A whose JWT grants this AS accepts, looked up by the issuer of their AS.
  *
  * Back it with whatever holds the trust relationships;
  * [[identitychaining.zio.jwtgrant.persistence.InMemoryTrustedDomainRepository]] is for domains fixed in configuration.
  * An issuer names at most one domain, so a grant matches exactly one. A store that cannot be reached is a defect
  * (`orDie`): the request fails with a 500.
  */
trait TrustedDomainRepository {

  /** The domain whose AS is `issuer`, or None if this AS does not trust it. */
  def forIssuer(issuer: IssuerId): UIO[Option[TrustedDomain]]
}
