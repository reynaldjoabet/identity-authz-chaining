package identitychaining.zio.testkit

import zio.test.{TestResult, assertTrue}

import identitychaining.core.domain.oauth.OAuthError

/** Checks on token endpoint results. */
object ZioResults {

  /** Checks the error code, and any words the description must have. */
  def refusedWith[A](result: Either[OAuthError, A], code: String, words: String*): TestResult = {
    val found       = result.left.toOption.map(e => e.error: String)
    val description = result.left.toOption.flatMap(_.description).getOrElse("")
    assertTrue(found == Some(code), words.forall(description.contains))
  }
}
