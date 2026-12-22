package identitychaining.clientauth.domain

import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.ClientAuthMethod

/** The one credential a token request carries, read but not checked yet. The id is only what the request claims. */
private[identitychaining] enum PresentedCredential {
  case Secret(id: ClientId, secret: ClientSecret, method: ClientAuthMethod)

  /** A `private_key_jwt` client assertion whose `iss` and `sub` are both `id`. */
  case SignedAssertion(id: ClientId, jwt: SignedJWT, claims: JWTClaimsSet)
}
