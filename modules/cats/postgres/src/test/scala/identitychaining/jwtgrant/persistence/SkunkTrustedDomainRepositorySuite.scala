package identitychaining.jwtgrant.persistence

import cats.effect.{IO, Resource}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.{TrustedDomainRepository, TrustedDomainRepositorySuite}
import identitychaining.testkit.RegistrationRows.insertTrusted
import identitychaining.testkit.{CatsDatabase, PostgresSuite}

class SkunkTrustedDomainRepositorySuite extends TrustedDomainRepositorySuite with PostgresSuite {
  protected def repositoryOf(domains: List[TrustedDomain]): Resource[IO, Either[String, TrustedDomainRepository[IO]]] =
    CatsDatabase.skunk(insertTrusted(domains))(SkunkTrustedDomainRepository(_))
}
