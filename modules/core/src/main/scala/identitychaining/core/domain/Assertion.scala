package identitychaining.core.domain

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.core.json.stringCodec

// Credentials (this, SubjectToken, IssuedToken, ClientSecret) are small final classes, not refined types or case
// classes: a refined String prints its value, and a case class is a Product, whose fields test and logging tools print
// whatever its toString says. They must not end up in logs or test output. `value` is the credential itself, for the
// one place that sends or checks it; two credentials are compared in constant time.

/** A signed JWT in compact form (RFC 7515 section 7.1), three non-empty base64url parts: the `assertion` of a
  * `jwt-bearer` request, or a `client_assertion`. Only the shape is checked here; whether to trust it is up to the
  * validator.
  */
final class Assertion private (val value: String) {
  override def toString: String = "Assertion([redacted])"

  override def equals(other: Any): Boolean = other match {
    case that: Assertion => ConstantTimeEquality.areEqual(value, that.value)
    case _               => false
  }

  override def hashCode: Int = value.hashCode
}

object Assertion {
  given CanEqual[Assertion, Assertion] = CanEqual.derived

  private val CompactJws = "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+".r

  /** For JWTs this library has just signed. */
  private[identitychaining] def signed(compact: String): Assertion = Assertion(compact)

  def either(value: String): Either[String, Assertion] =
    Either.cond(CompactJws.matches(value), Assertion(value), "Should be a signed JWT in compact form")

  private[core] given codec: JsonValueCodec[Assertion] = stringCodec("JWT")(either)(_.value)
}
