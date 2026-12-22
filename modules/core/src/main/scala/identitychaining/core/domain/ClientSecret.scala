package identitychaining.core.domain

/** A client secret, as a client sends it (RFC 6749 section 2.3.1). */
final class ClientSecret private (val value: String) {
  override def toString: String = "ClientSecret([redacted])"

  override def equals(other: Any): Boolean = other match {
    case that: ClientSecret => ConstantTimeEquality.areEqual(value, that.value)
    case _                  => false
  }

  override def hashCode: Int = value.hashCode

  /** What an AS stores instead of the secret. */
  def hash: ClientSecretHash = ClientSecretHash.of(this)
}

object ClientSecret {
  given CanEqual[ClientSecret, ClientSecret] = CanEqual.derived

  def either(value: String): Either[String, ClientSecret] =
    Either.cond(value.nonEmpty, ClientSecret(value), "Should not be empty")
}
