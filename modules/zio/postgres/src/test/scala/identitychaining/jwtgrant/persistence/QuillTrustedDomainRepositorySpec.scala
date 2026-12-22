package identitychaining.jwtgrant.persistence

import zio.{Scope, URIO}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.{TrustedDomainRepository, TrustedDomainRepositorySpec}
import identitychaining.testkit.RegistrationRows.insertTrusted
import identitychaining.testkit.ZioDatabase

object QuillTrustedDomainRepositorySpec extends TrustedDomainRepositorySpec("QuillTrustedDomainRepository") {
  protected def repositoryOf(domains: List[TrustedDomain]): URIO[Scope, Either[String, TrustedDomainRepository]] =
    ZioDatabase.quill(insertTrusted(domains))(QuillTrustedDomainRepository.layer)
}
