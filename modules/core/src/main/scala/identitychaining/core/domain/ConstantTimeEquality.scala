package identitychaining.core.domain

import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest

/** Comparing credentials without revealing, through timing, how much of a guessed value is right. */
private[core] object ConstantTimeEquality {
  def areEqual(a: String, b: String): Boolean = MessageDigest.isEqual(a.getBytes(UTF_8), b.getBytes(UTF_8))
}
