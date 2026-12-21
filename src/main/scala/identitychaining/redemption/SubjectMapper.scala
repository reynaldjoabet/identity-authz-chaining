package identitychaining.redemption

import cats.Applicative
import cats.syntax.all.*

import identitychaining.model.*

/** Transcribes the subject (RFC 10092 section 2.5): who the grant's user is in this domain. B's AS MUST deny the
  * request if it cannot identify the subject (section 2.4.2), which is what None does.
  */
trait SubjectMapper[F[_]] {
  def localSubject(grant: ValidatedGrant): F[Option[Subject]]
}

object SubjectMapper {

  /** `<domain>/<sub>`: every user of a trusted domain is known here, and two domains' users never share a name (a
    * [[DomainId]] has no `/`). For resources that only need a stable id.
    */
  def namespaced[F[_]: Applicative]: SubjectMapper[F] =
    (grant: ValidatedGrant) => Option(Subject.assume(s"${grant.domain.id}/${grant.claims.subject}")).pure[F]

  /** Users this AS already knows, by the name their domain gives them, e.g. from account linking. Anyone else is
    * refused.
    */
  def table[F[_]: Applicative](entries: Map[(DomainId, Subject), Subject]): SubjectMapper[F] =
    (grant: ValidatedGrant) => entries.get((grant.domain.id, grant.claims.subject)).pure[F]
}
