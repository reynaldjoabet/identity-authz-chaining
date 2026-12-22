package identitychaining.jwtgrant.persistence

import zio.{Scope, URIO, ZIO}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.{TrustedDomainRepository, TrustedDomainRepositorySpec}

object InMemoryTrustedDomainRepositorySpec extends TrustedDomainRepositorySpec("InMemoryTrustedDomainRepository") {

  protected def repositoryOf(domains: List[TrustedDomain]): URIO[Scope, Either[String, TrustedDomainRepository]] =
    ZIO.succeed(InMemoryTrustedDomainRepository(domains))
}
