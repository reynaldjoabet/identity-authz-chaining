package identitychaining.zio.tokenexchange.service

import zio.{IO, ULayer, ZIO, ZLayer}

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.{TargetDomain, TranscribedClaims, ValidatedSubjectToken}
import identitychaining.tokenexchange.service.TokenExchangeRules

/** Claims transcription at the AS of domain A (RFC 10092 section 2.5): which name for the user B is told, and which
  * claims go with it. The scope has already been narrowed when this runs, and it may only be narrowed further.
  */
trait ClaimsTranscriptionService {

  /** A failure is a reason that refuses the exchange with `invalid_target`: this user may not be sent to this domain.
    */
  def transcribe(
      subject: ValidatedSubjectToken,
      client: Option[AuthenticatedClient],
      target: TargetDomain,
      scope: Option[Set[Scope]]
  ): IO[String, TranscribedClaims]
}

object ClaimsTranscriptionService {

  /** Keeps the user's `sub` as domain A knows it, and copies only the target's `forwardClaims`. B's AS then maps the
    * subject to its own name for them.
    */
  val forwardConfigured: ClaimsTranscriptionService =
    (subject: ValidatedSubjectToken, _: Option[AuthenticatedClient], target: TargetDomain, scope: Option[Set[Scope]]) =>
      ZIO.succeed(TokenExchangeRules.forwardConfigured(subject, target, scope))

  val forwardConfiguredLayer: ULayer[ClaimsTranscriptionService] = ZLayer.succeed(forwardConfigured)
}
