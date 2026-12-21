package identitychaining.testkit

import munit.Assertions.*

import identitychaining.core.domain.oauth.OAuthError

/** Assertions on token endpoint results. */
object Results {

  def errorOf[A](result: Either[OAuthError, A], code: String): OAuthError =
    result match {
      case Left(e)  => assertEquals(e.error: String, code, e.description); e
      case Right(t) => fail(s"expected $code, got $t")
    }

  def expectError[A](result: Either[OAuthError, A], code: String): Unit = {
    val _ = errorOf(result, code)
  }

  def tokenOf[A](result: Either[OAuthError, A]): A =
    result match {
      case Right(t) => t
      case Left(e)  => fail(s"expected a token, got ${e.error}: ${e.description.getOrElse("")}")
    }
}
