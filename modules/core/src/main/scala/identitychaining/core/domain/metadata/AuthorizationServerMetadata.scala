package identitychaining.core.domain.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given

import identitychaining.core.domain.*
import identitychaining.core.json.makerConfig

/** Authorization server metadata (RFC 8414 section 2) for an AS of either domain, or of both. An AS made with this
  * library builds its own with `MetadataService.authorizationServerMetadata`, in the server module.
  *
  * @param identityChainingRequestedTokenTypesSupported
  *   RFC 10092 section 3: the `requested_token_type` values a client may ask for in an exchange. Published by domain
  *   A's AS only.
  */
final case class AuthorizationServerMetadata(
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    jwksUri: Option[HttpsUrl],
    grantTypesSupported: List[String],
    tokenEndpointAuthMethodsSupported: Option[List[String]],
    tokenEndpointAuthSigningAlgValuesSupported: Option[List[String]],
    identityChainingRequestedTokenTypesSupported: Option[List[String]]
) derives CanEqual

object AuthorizationServerMetadata {
  given codec: JsonValueCodec[AuthorizationServerMetadata] =
    JsonCodecMaker.make(makerConfig)
}
