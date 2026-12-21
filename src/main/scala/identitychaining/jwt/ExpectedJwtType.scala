package identitychaining.jwt

import com.nimbusds.jose.{JOSEObjectType, JWSHeader}

/** What the `typ` header of a JWT must say (RFC 8725 section 3.11). */
enum ExpectedJwtType derives CanEqual {

  /** No `typ`, or the generic `JWT`. Every explicit type is refused, so a JWT made for something else (an access token,
    * a WAG, an ID-JAG) is not accepted here. RFC 10092 defines no type for its grant, so this is the default.
    */
  case Untyped

  /** Exactly this type, e.g. one a profile of RFC 10092 defines. Compared as RFC 7515 section 4.1.9 says. */
  case Explicit(value: String)

  def accepts(header: JWSHeader): Boolean = {
    val found = Option(header.getType).map(t => Jose.normalizeType(t.getType))
    this match {
      case Untyped         => found.forall(_ == Jose.normalizeType("JWT"))
      case Explicit(value) => found.contains(Jose.normalizeType(value))
    }
  }

  /** The `typ` to put on a JWT that this expectation accepts. */
  def headerValue: JOSEObjectType = this match {
    case Untyped         => JOSEObjectType.JWT
    case Explicit(value) => new JOSEObjectType(value)
  }
}
