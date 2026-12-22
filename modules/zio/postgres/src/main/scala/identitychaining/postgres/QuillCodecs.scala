package identitychaining.postgres

import io.getquill.MappedEncoding

import identitychaining.core.domain.{ClientSecretHash, VerificationKeys}
import identitychaining.postgres.Columns.TextType

/** Quill has no iron module, so these check the refined types, also as the elements of a `text[]`. An encoding reports
  * an error by throwing.
  */
private[identitychaining] object QuillCodecs {
  given [T <: String: TextType] => MappedEncoding[String, T] =
    MappedEncoding(value => Columns.orThrow(Columns.refined[T](value)))
  given [T <: String: TextType] => MappedEncoding[T, String] = MappedEncoding(identity)

  given MappedEncoding[String, VerificationKeys] = MappedEncoding(json => Columns.orThrow(Columns.jwks(json)))
  given MappedEncoding[String, ClientSecretHash] =
    MappedEncoding(hex => Columns.orThrow(ClientSecretHash.fromHex(hex)))
}
