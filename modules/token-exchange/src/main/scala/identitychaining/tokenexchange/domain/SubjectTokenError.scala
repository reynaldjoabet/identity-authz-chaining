package identitychaining.tokenexchange.domain

import identitychaining.core.domain.*

/** Why a `subject_token` was refused. RFC 8693 section 2.2.2 makes all of them `invalid_request`, except keys that
  * cannot be fetched, which is this AS's problem, not the client's.
  */
enum SubjectTokenError derives CanEqual {
  case UnsupportedType(tokenType: TokenTypeId)
  case Invalid(reason: String)

  /** RFC 10092 section 5.3: the client may not use this token, e.g. it was issued to another client. */
  case NotForThisClient
  case KeysUnavailable(reason: String)
}
