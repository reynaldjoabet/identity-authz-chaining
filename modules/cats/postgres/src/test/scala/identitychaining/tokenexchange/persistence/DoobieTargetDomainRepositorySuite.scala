package identitychaining.tokenexchange.persistence

import cats.effect.{IO, Resource}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.{TargetDomainRepository, TargetDomainRepositorySuite}
import identitychaining.testkit.RegistrationRows.insertTargets
import identitychaining.testkit.{CatsDatabase, PostgresSuite}

class DoobieTargetDomainRepositorySuite extends TargetDomainRepositorySuite with PostgresSuite {
  protected def repositoryOf(domains: List[TargetDomain]): Resource[IO, Either[String, TargetDomainRepository[IO]]] =
    CatsDatabase.doobie(insertTargets(domains))(DoobieTargetDomainRepository(_))
}
