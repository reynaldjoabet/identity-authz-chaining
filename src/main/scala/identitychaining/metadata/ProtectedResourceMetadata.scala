package identitychaining.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.model.readJson

/** The fields of protected resource metadata (RFC 9728 section 2) that a client reads to find the AS of domain B (RFC
  * 10092 section 2.2).
  */
final case class ProtectedResourceMetadata(
    resource: String,
    authorizationServers: Option[List[String]] = None
) derives CanEqual

object ProtectedResourceMetadata {
  given codec: JsonValueCodec[ProtectedResourceMetadata] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

  def parse(json: Array[Byte]): Either[String, ProtectedResourceMetadata] = readJson[ProtectedResourceMetadata](json)
}
