package identitychaining.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.model.readJson

// The fields are plain strings because these are read from the network. A derived codec would not check a refined
// type's constraint, so each reader checks the fields it uses. Unknown fields are ignored.

/** The fields of another AS's metadata (RFC 8414 section 2) that identity chaining reads. */
final case class IssuerMetadata(
    issuer: String,
    tokenEndpoint: Option[String] = None,
    jwksUri: Option[String] = None
) derives CanEqual

object IssuerMetadata {
  given codec: JsonValueCodec[IssuerMetadata] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

  def parse(json: Array[Byte]): Either[String, IssuerMetadata] = readJson[IssuerMetadata](json)
}
