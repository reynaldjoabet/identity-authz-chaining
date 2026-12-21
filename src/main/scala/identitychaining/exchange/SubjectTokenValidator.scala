package identitychaining.exchange

import java.time.Instant

import identitychaining.model.*

/** A `subject_token` that checked out: who the user is in domain A, and what the token allows. */
final case class ValidatedSubject(
    subject: Subject,
    scope: Option[Set[Scope]],
    expiresAt: Option[Instant],
    claims: Map[ExtraClaimName, AnyRef] = Map.empty
)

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

/** Checks a `subject_token` (RFC 10092 section 2.3.2). How the client got it is out of the RFC's scope, so this is
  * pluggable: [[SelfIssuedAccessTokens]] handles access tokens this AS issued itself.
  */
trait SubjectTokenValidator[F[_]] {

  /** The `subject_token_type`s this accepts. */
  def supportedTypes: Set[TokenTypeId]

  /** @param client
    *   the requesting client: the authenticated one, or the `client_id` of a public client. RFC 10092 section 5.3 says
    *   to check that it may use this token.
    */
  def validate(
      token: SubjectToken,
      tokenType: TokenTypeId,
      client: Option[ClientId]
  ): F[Either[SubjectTokenError, ValidatedSubject]]
}
