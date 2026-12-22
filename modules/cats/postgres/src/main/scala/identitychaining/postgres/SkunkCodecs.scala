package identitychaining.postgres

import skunk.codec.all.{_text, text}
import skunk.{Codec, Decoder}

import identitychaining.core.domain.{ClientSecretHash, VerificationKeys}
import identitychaining.postgres.Columns.TextType

/** The columns that iron-skunk has no codec for, and the text codec that it builds its own on. */
private[identitychaining] object SkunkCodecs {
  given Codec[String] = text

  /** The codec of `T`, for use in a query. */
  def column[T](using codec: Codec[T]): Codec[T] = codec

  /** `text[]` as a list. */
  def listOf[T: TextType]: Decoder[List[T]] =
    _text.emap(values => Columns.refinedList[T](values.flattenTo(List)))

  val jwks: Decoder[VerificationKeys]       = text.emap(Columns.jwks)
  val secretHash: Decoder[ClientSecretHash] = text.emap(ClientSecretHash.fromHex)
}
