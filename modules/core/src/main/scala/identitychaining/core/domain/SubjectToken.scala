package identitychaining.core.domain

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
