package identitychaining.core.domain

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.core.json.stringCodec

/** A token this library issues or receives: a JWT grant or an access token. */
final case class IssuedToken private (value: String) derives CanEqual {
  override def toString: String = "IssuedToken([redacted])"
}

object IssuedToken {
  def either(value: String): Either[String, IssuedToken] =
    Either.cond(value.nonEmpty, new IssuedToken(value), "Should not be empty")

  /** For tokens this library has just signed. */
  private[identitychaining] def signed(value: String): IssuedToken = new IssuedToken(value)

  private[core] given codec: JsonValueCodec[IssuedToken] = stringCodec("token")(either)(_.value)
}
