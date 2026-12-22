package identitychaining.zio.tokenexchange.service

import zio.UIO

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.TargetDomain

/** The domains B that clients of this AS may chain to, looked up by how a token exchange request names them: its
  * `resource` or its `audience` (RFC 8693 section 2.1).
  *
  * Back it with whatever holds the domains;
  * [[identitychaining.zio.tokenexchange.persistence.InMemoryTargetDomainRepository]] is for domains fixed in
  * configuration. Each `resource` and each `audience` value names at most one domain. A store that cannot be reached is
  * a defect (`orDie`): the request fails with a 500.
  */
trait TargetDomainRepository {

  /** The domain this `resource` value names, or None. */
  def forResource(resource: ResourceUri): UIO[Option[TargetDomain]]

  /** The domain this `audience` value names, or None. */
  def forAudience(audience: Audience): UIO[Option[TargetDomain]]
}
