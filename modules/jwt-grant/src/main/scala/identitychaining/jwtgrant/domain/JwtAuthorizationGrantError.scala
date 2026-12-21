package identitychaining.jwtgrant.domain

/** Why a grant was refused. All are `invalid_grant` (RFC 7523 section 3.1), except keys that cannot be fetched. */
enum JwtAuthorizationGrantError derives CanEqual {
  case Malformed(reason: String)
  case UntrustedIssuer(issuer: String)
  case WrongType(found: Option[String])
  case DisallowedAlgorithm(alg: String)
  case NoMatchingKey
  case BadSignature
  case KeysUnavailable(reason: String)
  case InvalidClaims(reason: String)
  case Expired
  case Replayed
}
