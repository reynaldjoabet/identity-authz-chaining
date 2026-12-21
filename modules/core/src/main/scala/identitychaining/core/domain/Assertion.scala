package identitychaining.core.domain

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.core.json.stringCodec

// Credentials (this, SubjectToken, IssuedToken, ClientSecret) are small final classes rather than refined types: a
// refined String prints its value, and these must not end up in logs. `value` is the credential itself, for the one
// place that sends or checks it.

/** A signed JWT in compact form (RFC 7515 section 7.1), three non-empty base64url parts: the `assertion` of a
  * `jwt-bearer` request, or a `client_assertion`. Only the shape is checked here; whether to trust it is up to the
  * validator.
  */
final case class Assertion private (value: String) derives CanEqual {
  override def toString: String = "Assertion([redacted])"
}

object Assertion {
  private val CompactJws = "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+".r

  /** For JWTs this library has just signed. */
  private[identitychaining] def signed(compact: String): Assertion = new Assertion(compact)

  def either(value: String): Either[String, Assertion] =
    Either.cond(CompactJws.matches(value), new Assertion(value), "Should be a signed JWT in compact form")

  private[core] given codec: JsonValueCodec[Assertion] = stringCodec("JWT")(either)(_.value)
}
