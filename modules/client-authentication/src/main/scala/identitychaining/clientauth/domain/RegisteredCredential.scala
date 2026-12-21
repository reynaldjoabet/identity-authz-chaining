package identitychaining.clientauth.domain

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource

/** What a registered client authenticates with. */
enum RegisteredCredential {

  /** A shared secret, stored hashed. `client_secret_post` is accepted only if `allowPost`: RFC 6749 section 2.3.1 says
    * the body SHOULD NOT carry it.
    */
  case Secret(hash: ClientSecretHash, allowPost: Boolean = false)

  /** A JWT signed with one of the client's keys (RFC 7523 section 2.2). RFC 9700 section 2.5 prefers this to secrets.
    */
  case PrivateKeyJwt(keys: KeySource)
}
