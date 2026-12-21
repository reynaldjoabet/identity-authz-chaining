package identitychaining.model

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

// Credentials are small final classes rather than refined types: a refined String prints its value, and these must not
// end up in logs. `value` is the credential itself, for the one place that sends or checks it.

/** A signed JWT in compact form (RFC 7515 section 7.1), three non-empty base64url parts: the `assertion` of a
  * `jwt-bearer` request, or a `client_assertion`. Only the shape is checked here; whether to trust it is up to the
  * validator.
  */
final case class Assertion private (value: String) derives CanEqual {
  override def toString: String = "Assertion([redacted])"
}

object Assertion {
  private val CompactJws = "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+".r

  def either(value: String): Either[String, Assertion] =
    Either.cond(CompactJws.matches(value), new Assertion(value), "Should be a signed JWT in compact form")
}

/** The `subject_token` of a token exchange request (RFC 8693 section 2.1): any security token, of the type
  * `subject_token_type` names.
  */
final case class SubjectToken private (value: String) derives CanEqual {
  override def toString: String = "SubjectToken([redacted])"
}

object SubjectToken {
  def either(value: String): Either[String, SubjectToken] =
    Either.cond(value.nonEmpty, new SubjectToken(value), "Should not be empty")
}

/** A token this library issues or receives: a JWT grant or an access token. */
final case class IssuedToken private (value: String) derives CanEqual {
  override def toString: String = "IssuedToken([redacted])"
}

object IssuedToken {
  def either(value: String): Either[String, IssuedToken] =
    Either.cond(value.nonEmpty, new IssuedToken(value), "Should not be empty")

  /** For tokens this library has just signed. */
  private[identitychaining] def signed(value: String): IssuedToken = new IssuedToken(value)
}

/** A client secret, as a client sends it (RFC 6749 section 2.3.1). */
final case class ClientSecret private (value: String) derives CanEqual {
  override def toString: String = "ClientSecret([redacted])"

  /** What an AS stores instead of the secret. */
  def hash: ClientSecretHash = ClientSecretHash.of(this)
}

object ClientSecret {
  def either(value: String): Either[String, ClientSecret] =
    Either.cond(value.nonEmpty, new ClientSecret(value), "Should not be empty")
}

/** The SHA-256 of a client secret, which is what an AS keeps.
  *
  * A fast hash is enough only for secrets the AS generated with at least 128 bits of randomness, as client secrets
  * should be: there is nothing to guess. Do not use it for secrets a person chose.
  */
final class ClientSecretHash private (private val bytes: Array[Byte]) {

  /** In constant time, so the time taken says nothing about how much of the secret was right. */
  def matches(secret: ClientSecret): Boolean = MessageDigest.isEqual(bytes, ClientSecretHash.digest(secret.value))

  override def toString: String = "ClientSecretHash([redacted])"
}

object ClientSecretHash {
  def of(secret: ClientSecret): ClientSecretHash = new ClientSecretHash(digest(secret.value))

  /** A stored hash, as 64 hex digits. */
  def fromHex(hex: String): Either[String, ClientSecretHash] =
    Either.cond(
      hex.matches("[0-9a-fA-F]{64}"),
      new ClientSecretHash(hex.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray),
      "Should be a SHA-256 as 64 hex digits"
    )

  private def digest(s: String): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8))
}
