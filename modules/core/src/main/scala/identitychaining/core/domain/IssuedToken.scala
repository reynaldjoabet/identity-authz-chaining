package identitychaining.core.domain

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.core.json.stringCodec

/** A token this library issues or receives: a JWT grant or an access token. */
final class IssuedToken private (val value: String) {
  override def toString: String = "IssuedToken([redacted])"

  override def equals(other: Any): Boolean = other match {
    case that: IssuedToken => ConstantTimeEquality.areEqual(value, that.value)
    case _                 => false
  }

  override def hashCode: Int = value.hashCode
}

object IssuedToken {
  given CanEqual[IssuedToken, IssuedToken] = CanEqual.derived

  def either(value: String): Either[String, IssuedToken] =
    Either.cond(value.nonEmpty, IssuedToken(value), "Should not be empty")

  /** For tokens this library has just signed. */
  private[identitychaining] def signed(value: String): IssuedToken = IssuedToken(value)

  private[core] given codec: JsonValueCodec[IssuedToken] = stringCodec("token")(either)(_.value)
}
