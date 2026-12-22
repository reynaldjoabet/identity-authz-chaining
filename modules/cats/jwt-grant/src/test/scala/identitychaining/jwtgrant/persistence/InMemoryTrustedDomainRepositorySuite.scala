package identitychaining.jwtgrant.persistence

import cats.effect.{IO, Resource}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.{TrustedDomainRepository, TrustedDomainRepositorySuite}

class InMemoryTrustedDomainRepositorySuite extends TrustedDomainRepositorySuite {

  protected def repositoryOf(domains: List[TrustedDomain]): Resource[IO, Either[String, TrustedDomainRepository[IO]]] =
    Resource.pure(InMemoryTrustedDomainRepository[IO](domains))
}
