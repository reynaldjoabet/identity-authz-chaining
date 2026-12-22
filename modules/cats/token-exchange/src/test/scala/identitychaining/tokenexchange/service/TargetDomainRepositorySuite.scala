package identitychaining.tokenexchange.service

import cats.effect.{IO, Resource}
import munit.CatsEffectSuite

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.testkit.TargetDomainRepositoryCases.*
import identitychaining.testkit.TestValues.valid

/** The tests every [[TargetDomainRepository]] must pass. To test a new one, extend this and say how to make it. */
abstract class TargetDomainRepositorySuite extends CatsEffectSuite {

  /** A repository that holds exactly these, or why they were refused. A database adapter writes them to empty tables
    * here, and clears up when the resource is released.
    */
  protected def repositoryOf(domains: List[TargetDomain]): Resource[IO, Either[String, TargetDomainRepository[IO]]]

  byResource.foreach { (name, value, expected) =>
    test(name) {
      repositoryOf(targets).use { repository =>
        valid(repository).forResource(value).map(found => assertEquals(found, expected))
      }
    }
  }

  byAudience.foreach { (name, value, expected) =>
    test(name) {
      repositoryOf(targets).use { repository =>
        valid(repository).forAudience(value).map(found => assertEquals(found, expected))
      }
    }
  }

  refused.foreach { (name, domains) =>
    test(s"refuses $name")(repositoryOf(domains).use(r => IO(assert(r.isLeft))))
  }
}
