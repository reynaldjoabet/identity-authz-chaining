package identitychaining.core.domain

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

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
