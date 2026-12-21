package identitychaining.tokenexchange.service.ports

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.TargetDomain

/** The domains B that clients of this AS may chain to, looked up by how a token exchange request names them: its
  * `resource` or its `audience` (RFC 8693 section 2.1).
  *
  * Back it with whatever holds the domains;
  * [[identitychaining.tokenexchange.persistence.InMemoryTargetDomainRepository]] is for domains fixed in configuration.
  * Each `resource` and each `audience` value names at most one domain.
  */
trait TargetDomainRepository[F[_]] {

  /** The domain this `resource` value names, or None. */
  def forResource(resource: ResourceUri): F[Option[TargetDomain]]

  /** The domain this `audience` value names, or None. */
  def forAudience(audience: Audience): F[Option[TargetDomain]]
}
