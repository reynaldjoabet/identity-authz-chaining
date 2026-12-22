package identitychaining.core.domain.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.core.json.{makerConfig, readJson}

// The fields are plain strings, and each reader checks the ones it uses. With refined types, one bad field would refuse
// the whole document: a client that needs only `token_endpoint` would fail on a bad `jwks_uri`. Unknown fields are
// ignored.

/** The fields of another AS's metadata (RFC 8414 section 2) that identity chaining reads. */
final case class IssuerMetadata(
    issuer: String,
    tokenEndpoint: Option[String] = None,
    jwksUri: Option[String] = None
) derives CanEqual

object IssuerMetadata {
  given codec: JsonValueCodec[IssuerMetadata] =
    JsonCodecMaker.make(makerConfig)

  def parse(json: Array[Byte]): Either[String, IssuerMetadata] = readJson[IssuerMetadata](json)
}
