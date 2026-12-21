package identitychaining.testkit

import munit.Assertions.*

import identitychaining.oauth.*

/** Assertions on token endpoint results. */
object Results {

  def errorOf(result: Either[OAuthError, TokenResponse], code: String): OAuthError =
    result match {
      case Left(e)  => assertEquals(e.error.value, code, e.description); e
      case Right(t) => fail(s"expected $code, got a token with scope ${t.scope}")
    }

  def expectError(result: Either[OAuthError, TokenResponse], code: String): Unit = {
    val _ = errorOf(result, code)
  }

  def tokenOf(result: Either[OAuthError, TokenResponse]): TokenResponse =
    result match {
      case Right(t) => t
      case Left(e)  => fail(s"expected a token, got ${e.error.value}: ${e.description}")
    }
}
