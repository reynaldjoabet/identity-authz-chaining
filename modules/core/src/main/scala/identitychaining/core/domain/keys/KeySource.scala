package identitychaining.core.domain.keys

import identitychaining.core.domain.*

/** Where the verification keys of another party come from: an AS of another domain, or a client that authenticates with
  * `private_key_jwt`.
  *
  * Keys only ever come from here. Nothing in a JWT (jku, jwk, x5u) is used to locate or supply a key (RFC 8725 sections
  * 3.8 and 3.10).
  */
enum KeySource {

  /** Keys entered by an administrator; rotation is by hand (RFC 10092 section 2.1, first option). */
  case Static(keys: VerificationKeys)

  /** Keys fetched from somewhere, and cached. */
  case Remote(location: RemoteKeyLocation)
}
