package identitychaining.tokenexchange.persistence

import cats.Applicative
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TargetDomainRepository

/** A [[identitychaining.tokenexchange.service.TargetDomainRepository]] of domains fixed in configuration. */
final class InMemoryTargetDomainRepository[F[_]: Applicative] private (domains: TargetDomainsByName)
    extends TargetDomainRepository[F] {
  def forResource(resource: ResourceUri): F[Option[TargetDomain]] = domains.forResource(resource).pure[F]
  def forAudience(audience: Audience): F[Option[TargetDomain]]    = domains.forAudience(audience).pure[F]
}

object InMemoryTargetDomainRepository {

  /** Refuses two domains with one id, and a `resource` or `audience` value that names two domains. A domain with no
    * `resource` or `audience` value could never be named, so it is refused too.
    */
  def apply[F[_]: Applicative](domains: List[TargetDomain]): Either[String, TargetDomainRepository[F]] =
    TargetDomainsByName.from(domains).map(new InMemoryTargetDomainRepository[F](_))
}
