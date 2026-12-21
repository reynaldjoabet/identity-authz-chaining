package identitychaining.tokenexchange.service

import cats.Applicative
import cats.syntax.all.*

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.{TargetDomain, TranscribedClaims, ValidatedSubjectToken}

/** Claims transcription at the AS of domain A (RFC 10092 section 2.5): which name for the user B is told, and which
  * claims go with it. The scope has already been narrowed when this runs, and it may only be narrowed further.
  */
trait ClaimsTranscriptionService[F[_]] {

  /** Left(reason) refuses the exchange with `invalid_target`: this user may not be sent to this domain. */
  def transcribe(
      subject: ValidatedSubjectToken,
      client: Option[AuthenticatedClient],
      target: TargetDomain,
      scope: Option[Set[Scope]]
  ): F[Either[String, TranscribedClaims]]
}

object ClaimsTranscriptionService {

  /** Keeps the user's `sub` as domain A knows it, and copies only the target's `forwardClaims`. B's AS then maps the
    * subject to its own name for them.
    */
  def forwardConfigured[F[_]: Applicative]: ClaimsTranscriptionService[F] =
    (subject: ValidatedSubjectToken, _: Option[AuthenticatedClient], target: TargetDomain, scope: Option[Set[Scope]]) =>
      TranscribedClaims(
        subject.subject,
        scope,
        subject.claims.filter { case (k, _) => target.forwardClaims.contains(k) }
      )
        .asRight[String]
        .pure[F]
}
