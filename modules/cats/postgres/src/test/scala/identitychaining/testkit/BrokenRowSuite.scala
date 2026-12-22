package identitychaining.testkit

import cats.effect.{IO, Resource}
import munit.CatsEffectSuite

import identitychaining.clientauth.persistence.{DoobieClientRepository, SkunkClientRepository}
import identitychaining.clientauth.service.ClientRepository
import identitychaining.testkit.TestValues.valid
import identitychaining.tokenexchange.persistence.{DoobieTargetDomainRepository, SkunkTargetDomainRepository}
import identitychaining.tokenexchange.service.TargetDomainRepository

/** A stored value that breaks the rule of its type fails the request. It is never read, nor taken for "not found". */
class BrokenRowSuite extends CatsEffectSuite with PostgresSuite {

  private def refusesClient(repository: Resource[IO, Either[String, ClientRepository[IO]]]): IO[Unit] =
    repository.use(r => valid(r).find(BrokenRows.client).attempt).map { found =>
      assert(found.left.exists(BrokenRows.explains(_, BrokenRows.UrlRule)), found)
    }

  private def refusesTarget(repository: Resource[IO, Either[String, TargetDomainRepository[IO]]]): IO[Unit] =
    repository.use(r => valid(r).forResource(BrokenRows.resource).attempt).map { found =>
      assert(found.left.exists(BrokenRows.explains(_, BrokenRows.ScopeRule)), found)
    }

  test("doobie: a column") {
    refusesClient(CatsDatabase.doobie(BrokenRows.insertClient)(DoobieClientRepository(_)))
  }
  test("doobie: an element of an array") {
    refusesTarget(CatsDatabase.doobie(BrokenRows.insertTarget)(DoobieTargetDomainRepository(_)))
  }
  test("skunk: a column") {
    refusesClient(CatsDatabase.skunk(BrokenRows.insertClient)(SkunkClientRepository(_)))
  }
  test("skunk: an element of an array") {
    refusesTarget(CatsDatabase.skunk(BrokenRows.insertTarget)(SkunkTargetDomainRepository(_)))
  }
}
