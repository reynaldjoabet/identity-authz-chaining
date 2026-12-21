package identitychaining.exchange

import cats.Applicative
import cats.syntax.all.*

import identitychaining.model.*
import identitychaining.oauth.AuthenticatedClient

/** What goes into the JWT grant about the user (RFC 10092 section 2.5). */
final case class GrantContent(subject: Subject, scope: Option[Set[Scope]], claims: Map[ExtraClaimName, AnyRef])

/** Claims transcription at the AS of domain A (RFC 10092 section 2.5): which name for the user B is told, and which
  * claims go with it. The scope has already been narrowed when this runs, and it may only be narrowed further.
  */
trait GrantTranscription[F[_]] {

  /** Left(reason) refuses the exchange with `invalid_target`: this user may not be sent to this domain. */
  def transcribe(
      subject: ValidatedSubject,
      client: Option[AuthenticatedClient],
      partner: PartnerDomain,
      scope: Option[Set[Scope]]
  ): F[Either[String, GrantContent]]
}

object GrantTranscription {

  /** Keeps the user's `sub` as domain A knows it, and copies only the partner's `forwardClaims`. B's AS then maps the
    * subject to its own name for them.
    */
  def forwardConfigured[F[_]: Applicative]: GrantTranscription[F] =
    (subject: ValidatedSubject, _: Option[AuthenticatedClient], partner: PartnerDomain, scope: Option[Set[Scope]]) =>
      GrantContent(subject.subject, scope, subject.claims.filter { case (k, _) => partner.forwardClaims.contains(k) })
        .asRight[String]
        .pure[F]
}
