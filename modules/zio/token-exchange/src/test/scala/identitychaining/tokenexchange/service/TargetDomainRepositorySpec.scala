package identitychaining.tokenexchange.service

import zio.test.Assertion.equalTo
import zio.test.{Spec, ZIOSpecDefault, assert, assertTrue}
import zio.{Scope, URIO, ZIO}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.testkit.TargetDomainRepositoryCases.*
import identitychaining.testkit.TestValues.valid

/** The tests every [[TargetDomainRepository]] must pass. To test a new one, extend this and say how to make it.
  *
  * @param name
  *   the name of the repository under test
  */
abstract class TargetDomainRepositorySpec(name: String) extends ZIOSpecDefault {

  /** A repository that holds exactly these, or why they were refused. A database adapter writes them to empty tables
    * here, and clears up when the scope ends.
    */
  protected def repositoryOf(domains: List[TargetDomain]): URIO[Scope, Either[String, TargetDomainRepository]]

  final def spec: Spec[Any, Any] = {
    val lookupTests = byResource.map { (name, value, expected) =>
      test(name) {
        ZIO
          .scoped(repositoryOf(targets).map(valid).flatMap(_.forResource(value)))
          .map(found => assert(found)(equalTo(expected)))
      }
    } ++ byAudience.map { (name, value, expected) =>
      test(name) {
        ZIO
          .scoped(repositoryOf(targets).map(valid).flatMap(_.forAudience(value)))
          .map(found => assert(found)(equalTo(expected)))
      }
    }
    val refusalTests = refused.map { (name, domains) =>
      test(s"refuses $name")(ZIO.scoped(repositoryOf(domains)).map(r => assertTrue(r.isLeft)))
    }
    suite(name)((lookupTests ++ refusalTests)*)
  }
}
