package identitychaining.jwtgrant.service

import cats.effect.{IO, Resource}
import munit.CatsEffectSuite

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.testkit.TrustedDomainRepositoryCases.*
import identitychaining.testkit.TestValues.valid

/** The tests every [[TrustedDomainRepository]] must pass. To test a new one, extend this and say how to make it. */
abstract class TrustedDomainRepositorySuite extends CatsEffectSuite {

  /** A repository that holds exactly these, or why they were refused. A database adapter writes them to empty tables
    * here, and clears up when the resource is released.
    */
  protected def repositoryOf(domains: List[TrustedDomain]): Resource[IO, Either[String, TrustedDomainRepository[IO]]]

  lookups.foreach { (name, value, expected) =>
    test(name) {
      repositoryOf(trusted).use { repository =>
        valid(repository).forIssuer(value).map(found => assertEquals(found, expected))
      }
    }
  }

  refused.foreach { (name, domains) =>
    test(s"refuses $name")(repositoryOf(domains).use(r => IO(assert(r.isLeft))))
  }
}
