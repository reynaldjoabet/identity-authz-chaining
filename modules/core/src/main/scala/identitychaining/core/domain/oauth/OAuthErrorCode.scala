package identitychaining.core.domain.oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

import identitychaining.core.json.stringCodec

/** An OAuth `error` code (RFC 6749 section 5.2), such as `invalid_grant`. The set is open: RFC 6749 section 8.5 lets
  * extensions register more, and another AS may send any of them, so the values below are the ones the token endpoints
  * here return, not all there are.
  */
type OAuthErrorCode = OAuthErrorCode.T
object OAuthErrorCode extends RefinedSubtype[String, OAuthErrorCodeConstraint] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749 section 5.2
  val InvalidRequest: OAuthErrorCode       = OAuthErrorCode("invalid_request")
  val InvalidClient: OAuthErrorCode        = OAuthErrorCode("invalid_client")
  val InvalidGrant: OAuthErrorCode         = OAuthErrorCode("invalid_grant")
  val UnauthorizedClient: OAuthErrorCode   = OAuthErrorCode("unauthorized_client")
  val UnsupportedGrantType: OAuthErrorCode = OAuthErrorCode("unsupported_grant_type")
  val InvalidScope: OAuthErrorCode         = OAuthErrorCode("invalid_scope")

  /** RFC 8707 section 2 and RFC 8693 section 2.2.2. */
  val InvalidTarget: OAuthErrorCode = OAuthErrorCode("invalid_target")

  /** Defined in RFC 6749 section 4.1.2.1; used here when another party's keys cannot be fetched. */
  val TemporarilyUnavailable: OAuthErrorCode = OAuthErrorCode("temporarily_unavailable")

  private[core] given codec: JsonValueCodec[OAuthErrorCode] = stringCodec("error code")(either)(c => c)
}

/** RFC 6749 section 5.2: `error = 1*NQSCHAR`, where `NQSCHAR = %x20-21 / %x23-5B / %x5D-7E`. */
type OAuthErrorCodeConstraint =
  DescribedAs[Match["[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]+"], "Should be 1*NQSCHAR (RFC 6749 section 5.2)"]
