package identitychaining.core.domain.keys

import identitychaining.core.domain.*

/** Where the keys of another party are published. */
enum RemoteKeyLocation derives CanEqual {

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
