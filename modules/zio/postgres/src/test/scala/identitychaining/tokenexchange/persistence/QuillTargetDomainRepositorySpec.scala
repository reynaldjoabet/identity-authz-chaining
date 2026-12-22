package identitychaining.tokenexchange.persistence

import zio.{Scope, URIO}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.{TargetDomainRepository, TargetDomainRepositorySpec}
import identitychaining.testkit.RegistrationRows.insertTargets
import identitychaining.testkit.ZioDatabase

object QuillTargetDomainRepositorySpec extends TargetDomainRepositorySpec("QuillTargetDomainRepository") {
  protected def repositoryOf(domains: List[TargetDomain]): URIO[Scope, Either[String, TargetDomainRepository]] =
    ZioDatabase.quill(insertTargets(domains))(QuillTargetDomainRepository.layer)
}
