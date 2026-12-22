package identitychaining.jwtgrant.service

import zio.test.Assertion.equalTo
import zio.test.{Spec, ZIOSpecDefault, assert, assertTrue}
import zio.{Scope, URIO, ZIO}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.testkit.TrustedDomainRepositoryCases.*
import identitychaining.testkit.TestValues.valid

/** The tests every [[TrustedDomainRepository]] must pass. To test a new one, extend this and say how to make it.
  *
  * @param name
  *   the name of the repository under test
  */
abstract class TrustedDomainRepositorySpec(name: String) extends ZIOSpecDefault {

  /** A repository that holds exactly these, or why they were refused. A database adapter writes them to empty tables
    * here, and clears up when the scope ends.
    */
  protected def repositoryOf(domains: List[TrustedDomain]): URIO[Scope, Either[String, TrustedDomainRepository]]

  final def spec: Spec[Any, Any] = {
    val lookupTests = lookups.map { (name, value, expected) =>
      test(name) {
        ZIO
          .scoped(repositoryOf(trusted).map(valid).flatMap(_.forIssuer(value)))
          .map(found => assert(found)(equalTo(expected)))
      }
    }
    val refusalTests = refused.map { (name, domains) =>
      test(s"refuses $name")(ZIO.scoped(repositoryOf(domains)).map(r => assertTrue(r.isLeft)))
    }
    suite(name)((lookupTests ++ refusalTests)*)
  }
}
