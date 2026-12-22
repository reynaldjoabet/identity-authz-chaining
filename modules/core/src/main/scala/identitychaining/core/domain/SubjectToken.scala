package identitychaining.core.domain

/** The `subject_token` of a token exchange request (RFC 8693 section 2.1): any security token, of the type
  * `subject_token_type` names.
  */
final class SubjectToken private (val value: String) {
  override def toString: String = "SubjectToken([redacted])"

  override def equals(other: Any): Boolean = other match {
    case that: SubjectToken => ConstantTimeEquality.areEqual(value, that.value)
    case _                  => false
  }

  override def hashCode: Int = value.hashCode
}

object SubjectToken {
  given CanEqual[SubjectToken, SubjectToken] = CanEqual.derived

  def either(value: String): Either[String, SubjectToken] =
    Either.cond(value.nonEmpty, SubjectToken(value), "Should not be empty")
}
