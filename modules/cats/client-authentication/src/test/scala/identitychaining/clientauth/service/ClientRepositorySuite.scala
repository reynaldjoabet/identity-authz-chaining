package identitychaining.clientauth.service

import cats.effect.{IO, Resource}
import munit.CatsEffectSuite

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.testkit.ClientRepositoryCases.*
import identitychaining.testkit.TestValues.valid

/** The tests every [[ClientRepository]] must pass. To test a new one, extend this and say how to make it. */
abstract class ClientRepositorySuite extends CatsEffectSuite {

  /** A repository that holds exactly these, or why they were refused. A database adapter writes them to empty tables
    * here, and clears up when the resource is released.
    */
  protected def repositoryOf(clients: List[RegisteredClient]): Resource[IO, Either[String, ClientRepository[IO]]]

  lookups.foreach { (name, value, expected) =>
    test(name) {
      repositoryOf(registered).use { repository =>
        valid(repository).find(value).map(found => assert(same(found, expected), found))
      }
    }
  }

  refused.foreach { (name, clients) =>
    test(s"refuses $name")(repositoryOf(clients).use(r => IO(assert(r.isLeft))))
  }
}
