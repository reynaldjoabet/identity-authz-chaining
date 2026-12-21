package identitychaining.model.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

/** Authorization server metadata (RFC 8414 section 2) for an AS of either domain, or of both. This AS's own is made by
  * [[identitychaining.service.metadata.MetadataService.authorizationServerMetadata]].
  *
  * @param identityChainingRequestedTokenTypesSupported
  *   RFC 10092 section 3: the `requested_token_type` values a client may ask for in an exchange. Published by domain
  *   A's AS only.
  */
final case class AuthorizationServerMetadata(
    issuer: String,
    tokenEndpoint: String,
    jwksUri: Option[String],
    grantTypesSupported: List[String],
    tokenEndpointAuthMethodsSupported: Option[List[String]],
    tokenEndpointAuthSigningAlgValuesSupported: Option[List[String]],
    identityChainingRequestedTokenTypesSupported: Option[List[String]]
) derives CanEqual

object AuthorizationServerMetadata {
  given codec: JsonValueCodec[AuthorizationServerMetadata] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))
}
