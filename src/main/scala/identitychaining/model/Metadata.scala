package identitychaining.model

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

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

  def parse(json: Array[Byte]): Either[String, IssuerMetadata] = Json.read[IssuerMetadata](json)
}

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

  def parse(json: Array[Byte]): Either[String, ProtectedResourceMetadata] = Json.read[ProtectedResourceMetadata](json)
}

private[identitychaining] object Json {
  // The message may end up in an error or a log, so it must not contain a dump of the body.
  private val readerConfig = ReaderConfig.withAppendHexDumpToParseException(false)

  def read[A: JsonValueCodec](json: Array[Byte]): Either[String, A] =
    try Right(readFromArray[A](json, readerConfig))
    catch { case e: JsonReaderException => Left(e.getMessage) }
}
