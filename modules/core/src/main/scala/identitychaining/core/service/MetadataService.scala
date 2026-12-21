package identitychaining.core.service

import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.{ClientAuthMethod, GrantType}

/** Decides what this AS publishes about itself. */
object MetadataService {

  /** This AS's metadata (RFC 8414 section 2): only what it supports, so that clients do not try anything else.
    *
    * @param grantTypes
    *   the grant types the token endpoint handles, e.g. each `GrantTypeService`'s `grantType`
    * @param authMethods
    *   the client authentication methods accepted, e.g. `ClientAuthenticationService.methods`
    * @param jwksUri
    *   where this AS publishes the keys that verify what it signs: the grants (domain A) or access tokens (domain B)
    * @param clientAssertionAlgorithms
    *   the algorithms accepted on `private_key_jwt` client assertions, published only if that method is accepted
    */
  def authorizationServerMetadata(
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
      // RFC 10092 section 3: only an AS that does the token exchange of section 2.3.
      identityChainingRequestedTokenTypesSupported = Option.when(
        grants.contains(GrantType.TokenExchange.value)
      )(List(TokenTypeId.Jwt))
    )
  }
}
