package identitychaining.testkit

import zio.test.{Spec, TestResult, ZIOSpecDefault, assertTrue}
import zio.{Cause, Scope, URIO, ZIO}

import identitychaining.clientauth.persistence.{MagnumClientRepository, QuillClientRepository}
import identitychaining.clientauth.service.ClientRepository
import identitychaining.testkit.TestValues.valid
import identitychaining.tokenexchange.persistence.{MagnumTargetDomainRepository, QuillTargetDomainRepository}
import identitychaining.tokenexchange.service.TargetDomainRepository

/** A stored value that breaks the rule of its type fails the request. It is never read, nor taken for "not found". */
object BrokenRowSpec extends ZIOSpecDefault {

  private def refusesClient(repository: URIO[Scope, Either[String, ClientRepository]]) =
    ZIO.scoped(repository.map(valid).flatMap(_.find(BrokenRows.client))).sandbox.either.map(diesOf(BrokenRows.UrlRule))

  private def refusesTarget(repository: URIO[Scope, Either[String, TargetDomainRepository]]) =
    ZIO
      .scoped(repository.map(valid).flatMap(_.forResource(BrokenRows.resource)))
      .sandbox
      .either
      .map(diesOf(BrokenRows.ScopeRule))

  private def diesOf(rule: String)(found: Either[Cause[Nothing], Any]): TestResult = {
    val refused = found.left.exists(_.defects.exists(BrokenRows.explains(_, rule)))
    assertTrue(refused)
  }

  def spec: Spec[Any, Any] = suite("A stored value that breaks the rule of its type is refused")(
    test("Magnum: a column")(
      refusesClient(ZioDatabase.magnum(BrokenRows.insertClient)(MagnumClientRepository.layer))
    ),
    test("Magnum: an element of an array")(
      refusesTarget(ZioDatabase.magnum(BrokenRows.insertTarget)(MagnumTargetDomainRepository.layer))
    ),
    test("Quill: a column")(
      refusesClient(ZioDatabase.quill(BrokenRows.insertClient)(QuillClientRepository.layer))
    ),
    test("Quill: an element of an array")(
      refusesTarget(ZioDatabase.quill(BrokenRows.insertTarget)(QuillTargetDomainRepository.layer))
    )
  )
}
