package identitychaining.core.domain.oauth

/** The `Authorization: Basic` credentials of a request, already form-urldecoded as RFC 6749 section 2.3.1 requires. */
final case class BasicCredentials(username: String, password: String) {
  override def toString: String = s"BasicCredentials($username, [redacted])"
}
