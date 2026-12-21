package identitychaining.core.domain.oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

import identitychaining.core.json.stringCodec

/** An access token type (RFC 6749 section 7.1): the `token_type` of a token response, which says how the token is used.
  * Not to be confused with a token type identifier ([[identitychaining.core.domain.TokenTypeId]], RFC 8693 section 3).
  *
  * The set is open: the values below are all those in the IANA "OAuth Access Token Types" registry (RFC 6749 section
  * 11.1), and more may be registered. The value is case-insensitive (RFC 6749 section 5.1): compare with `sameAs`, not
  * `==`.
  */
type AccessTokenType = AccessTokenType.T
object AccessTokenType extends RefinedSubtype[String, AccessTokenTypeConstraint] {

  /** RFC 6750: sent as `Authorization: Bearer`. The type B's AS issues. */
  val Bearer: AccessTokenType = AccessTokenType("Bearer")

  /** RFC 8693 section 2.2.1: the issued token is not an access token, such as the JWT authorization grant. */
  val NotApplicable: AccessTokenType = AccessTokenType("N_A")

  /** RFC 9200 (ACE-OAuth): a proof-of-possession token, with `cnf` and `rs_cnf` in the response. */
  val PoP: AccessTokenType = AccessTokenType("PoP")

  /** RFC 9449: a DPoP-bound token, sent as `Authorization: DPoP` with a DPoP proof. */
  val DPoP: AccessTokenType = AccessTokenType("DPoP")

  private[core] given codec: JsonValueCodec[AccessTokenType] = stringCodec("token type")(either)(t => t)

  extension (t: AccessTokenType) {

    /** RFC 6749 section 5.1: the value is case-insensitive, so `bearer` is [[Bearer]]. */
    def sameAs(other: AccessTokenType): Boolean = t.equalsIgnoreCase(other)
  }
}

/** RFC 6749 appendix A.13: `token-type = type-name / URI-reference`, where `type-name = 1*name-char` and `name-char =
  * "-" / "." / "_" / DIGIT / ALPHA`. Of URI references, only absolute URIs are accepted.
  */
type AccessTokenTypeConstraint = DescribedAs[
  Match["[-._0-9A-Za-z]+|[A-Za-z][A-Za-z0-9+.-]*:[\\x21-\\x7E]+"],
  "Should be a type name or an absolute URI (RFC 6749 appendix A.13)"
]
