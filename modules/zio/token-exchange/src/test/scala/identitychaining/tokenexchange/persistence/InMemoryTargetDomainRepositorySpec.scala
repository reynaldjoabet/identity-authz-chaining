package identitychaining.tokenexchange.persistence

import zio.{Scope, URIO, ZIO}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.{TargetDomainRepository, TargetDomainRepositorySpec}

object InMemoryTargetDomainRepositorySpec extends TargetDomainRepositorySpec("InMemoryTargetDomainRepository") {

  protected def repositoryOf(domains: List[TargetDomain]): URIO[Scope, Either[String, TargetDomainRepository]] =
    ZIO.succeed(InMemoryTargetDomainRepository(domains))
}
