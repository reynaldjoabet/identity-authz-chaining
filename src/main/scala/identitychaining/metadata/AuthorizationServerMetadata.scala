package identitychaining.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.IdentityChaining
import identitychaining.model.*
import identitychaining.oauth.{TokenEndpointAuthMethod, ClientAuthenticator, GrantTypeHandler}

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

  /** @param jwksUri
    *   where this AS publishes the keys that verify what it signs: the grants (domain A) or access tokens (domain B)
    * @param clientAssertionAlgorithms
    *   the algorithms accepted on `private_key_jwt` client assertions, published if any client uses that method
    */
  def of[F[_]](
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      handlers: List[GrantTypeHandler[F, ?]],
      clients: ClientAuthenticator[F],
      jwksUri: Option[HttpsUrl] = None,
      clientAssertionAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all
  ): AuthorizationServerMetadata = {
    val grantTypes = handlers.map(_.grantType).distinct
    val methods    = clients.methods
    AuthorizationServerMetadata(
      issuer = issuer,
      tokenEndpoint = tokenEndpoint,
      jwksUri = jwksUri.map(u => u: String),
      grantTypesSupported = grantTypes,
      tokenEndpointAuthMethodsSupported = Option.when(methods.nonEmpty)(methods.map(_.value)),
      tokenEndpointAuthSigningAlgValuesSupported = Option.when(methods.contains(TokenEndpointAuthMethod.PrivateKeyJwt))(
        clientAssertionAlgorithms.toList.map(_.getName).sorted
      ),
      identityChainingRequestedTokenTypesSupported = Option.when(
        grantTypes.contains(IdentityChaining.TokenExchangeGrantType)
      )(List(IdentityChaining.JwtTokenType))
    )
  }
}
