package identitychaining.zio.tokenexchange.service

import zio.IO

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.{SubjectTokenError, ValidatedSubjectToken}

/** Checks a `subject_token` (RFC 10092 section 2.3.2). How the client got it is out of the RFC's scope, so this is
  * pluggable: [[SelfIssuedAccessTokenValidationService]] handles access tokens this AS issued itself.
  */
trait SubjectTokenValidationService {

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
  ): IO[SubjectTokenError, ValidatedSubjectToken]
}
