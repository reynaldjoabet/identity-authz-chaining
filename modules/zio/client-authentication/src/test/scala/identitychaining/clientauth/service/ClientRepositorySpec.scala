package identitychaining.clientauth.service

import zio.test.{Spec, ZIOSpecDefault, assertTrue}
import zio.{Scope, URIO, ZIO}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.testkit.ClientRepositoryCases.*
import identitychaining.testkit.TestValues.valid

/** The tests every [[ClientRepository]] must pass. To test a new one, extend this and say how to make it.
  *
  * @param name
  *   the name of the repository under test
  */
abstract class ClientRepositorySpec(name: String) extends ZIOSpecDefault {

  /** A repository that holds exactly these, or why they were refused. A database adapter writes them to empty tables
    * here, and clears up when the scope ends.
    */
  protected def repositoryOf(clients: List[RegisteredClient]): URIO[Scope, Either[String, ClientRepository]]

  final def spec: Spec[Any, Any] = {
    val lookupTests = lookups.map { (name, value, expected) =>
      test(name) {
        ZIO
          .scoped(repositoryOf(registered).map(valid).flatMap(_.find(value)))
          .map(found => assertTrue(same(found, expected)))
      }
    }
    val refusalTests = refused.map { (name, clients) =>
      test(s"refuses $name")(ZIO.scoped(repositoryOf(clients)).map(r => assertTrue(r.isLeft)))
    }
    suite(name)((lookupTests ++ refusalTests)*)
  }
}
