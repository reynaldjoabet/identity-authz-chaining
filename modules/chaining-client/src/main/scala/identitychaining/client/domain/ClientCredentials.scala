package identitychaining.client.domain

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey

/** How this client authenticates to an AS. */
enum ClientCredentials derives CanEqual {

  /** Sends no client credentials and no `client_id`. */
  case Anonymous

  /** A public client: sends `client_id` only. */
  case Public(id: ClientId)

  /** `client_secret_basic` (RFC 6749 section 2.3.1). */
  case SecretBasic(id: ClientId, secret: ClientSecret)

  /** `private_key_jwt` (RFC 7523 section 2.2): a fresh assertion per request, with the AS's issuer as its only `aud`
    * (RFC 10070) and `typ` `client-authentication+jwt`.
    */
  case PrivateKeyJwt(id: ClientId, key: SigningKey)
}
