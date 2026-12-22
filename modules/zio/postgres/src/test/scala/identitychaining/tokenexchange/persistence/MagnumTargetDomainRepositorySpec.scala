package identitychaining.tokenexchange.persistence

import zio.{Scope, URIO}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.{TargetDomainRepository, TargetDomainRepositorySpec}
import identitychaining.testkit.RegistrationRows.insertTargets
import identitychaining.testkit.ZioDatabase

object MagnumTargetDomainRepositorySpec extends TargetDomainRepositorySpec("MagnumTargetDomainRepository") {
  protected def repositoryOf(domains: List[TargetDomain]): URIO[Scope, Either[String, TargetDomainRepository]] =
    ZioDatabase.magnum(insertTargets(domains))(MagnumTargetDomainRepository.layer)
}
