package identitychaining.keys

import identitychaining.model.*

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
  case Remote(location: RemoteKeys)
}

enum RemoteKeys derives CanEqual {

  /** A JWK Set URL entered by an administrator. */
  case JwksUrl(url: HttpsUrl)

  /** The `jwks_uri` of the issuer's metadata: RFC 8414, or OpenID Connect Discovery if there is none (RFC 10092 section
    * 2.1, second option). The metadata `issuer` must be this issuer.
    */
  case FromMetadata(issuer: IssuerId)

  override def toString: String = this match {
    case JwksUrl(url)         => s"JWK Set $url"
    case FromMetadata(issuer) => s"metadata of $issuer"
  }
}
