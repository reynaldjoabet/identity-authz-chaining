package identitychaining.zio.tokenexchange.persistence

import zio.{Layer, UIO, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.persistence.TargetDomainsByName
import identitychaining.zio.tokenexchange.service.TargetDomainRepository

/** A [[identitychaining.zio.tokenexchange.service.TargetDomainRepository]] of domains fixed in configuration. */
final class InMemoryTargetDomainRepository private (domains: TargetDomainsByName) extends TargetDomainRepository {
  def forResource(resource: ResourceUri): UIO[Option[TargetDomain]] = ZIO.succeed(domains.forResource(resource))
  def forAudience(audience: Audience): UIO[Option[TargetDomain]]    = ZIO.succeed(domains.forAudience(audience))
}

object InMemoryTargetDomainRepository {

  /** Refuses two domains with one id, and a `resource` or `audience` value that names two domains. A domain with no
    * `resource` or `audience` value could never be named, so it is refused too.
    */
  def apply(domains: List[TargetDomain]): Either[String, TargetDomainRepository] =
    TargetDomainsByName.from(domains).map(new InMemoryTargetDomainRepository(_))

  def layer(domains: List[TargetDomain]): Layer[String, TargetDomainRepository] =
    ZLayer.fromZIO(ZIO.fromEither(apply(domains)))
}
