package identitychaining.core.domain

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
