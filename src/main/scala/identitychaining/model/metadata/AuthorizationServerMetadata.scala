package identitychaining.model.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.model.*
import identitychaining.model.oauth.{ClientAuthMethod, GrantType}

/** Authorization server metadata (RFC 8414 section 2) for an AS of either domain, or of both.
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

  /** @param grantTypes
    *   the grant types the token endpoint handles, e.g. each handler's `grantType`
    * @param authMethods
    *   the client authentication methods accepted, e.g. `ClientAuthenticationService.methods`
    * @param jwksUri
    *   where this AS publishes the keys that verify what it signs: the grants (domain A) or access tokens (domain B)
    * @param clientAssertionAlgorithms
    *   the algorithms accepted on `private_key_jwt` client assertions, published if any client uses that method
    */
  def of(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      grantTypes: List[GrantType],
      authMethods: List[ClientAuthMethod],
      jwksUri: Option[HttpsUrl] = None,
      clientAssertionAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all
  ): AuthorizationServerMetadata = {
    val grants  = grantTypes.map(_.value).distinct
    val methods = authMethods.distinct
    AuthorizationServerMetadata(
      issuer = issuer,
      tokenEndpoint = tokenEndpoint,
      jwksUri = jwksUri.map(u => u: String),
      grantTypesSupported = grants,
      tokenEndpointAuthMethodsSupported = Option.when(methods.nonEmpty)(methods.map(_.value)),
      tokenEndpointAuthSigningAlgValuesSupported = Option.when(methods.contains(ClientAuthMethod.PrivateKeyJwt))(
        clientAssertionAlgorithms.toList.map(_.getName).sorted
      ),
      identityChainingRequestedTokenTypesSupported = Option.when(
        grants.contains(GrantType.TokenExchange.value)
      )(List(TokenTypeId.Jwt))
    )
  }
}
