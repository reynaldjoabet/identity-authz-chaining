package identitychaining.tokenexchange.persistence

import cats.effect.{IO, Resource}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.{TargetDomainRepository, TargetDomainRepositorySuite}

class InMemoryTargetDomainRepositorySuite extends TargetDomainRepositorySuite {

  protected def repositoryOf(domains: List[TargetDomain]): Resource[IO, Either[String, TargetDomainRepository[IO]]] =
    Resource.pure(InMemoryTargetDomainRepository[IO](domains))
}
