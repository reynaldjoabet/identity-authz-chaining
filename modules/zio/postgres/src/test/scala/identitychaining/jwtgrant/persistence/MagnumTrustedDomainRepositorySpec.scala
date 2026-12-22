package identitychaining.jwtgrant.persistence

import zio.{Scope, URIO}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.{TrustedDomainRepository, TrustedDomainRepositorySpec}
import identitychaining.testkit.RegistrationRows.insertTrusted
import identitychaining.testkit.ZioDatabase

object MagnumTrustedDomainRepositorySpec extends TrustedDomainRepositorySpec("MagnumTrustedDomainRepository") {
  protected def repositoryOf(domains: List[TrustedDomain]): URIO[Scope, Either[String, TrustedDomainRepository]] =
    ZioDatabase.magnum(insertTrusted(domains))(MagnumTrustedDomainRepository.layer)
}
