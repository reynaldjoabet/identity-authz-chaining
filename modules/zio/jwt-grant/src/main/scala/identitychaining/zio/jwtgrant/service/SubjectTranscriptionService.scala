package identitychaining.zio.jwtgrant.service

import zio.{UIO, ULayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.ValidatedJwtAuthorizationGrant
import identitychaining.jwtgrant.service.DomainRules

/** Transcribes the subject (RFC 10092 section 2.5): who the grant's user is in this domain. B's AS MUST deny the
  * request if it cannot identify the subject (section 2.4.2), which is what None does.
  */
trait SubjectTranscriptionService {
  def localSubject(grant: ValidatedJwtAuthorizationGrant): UIO[Option[Subject]]
}

object SubjectTranscriptionService {

  /** `<domain>/<sub>`: every user of a trusted domain is known here, and two domains' users never share a name (a
    * [[identitychaining.core.domain.DomainId]] has no `/`). For resources that only need a stable id.
    */
  val namespaced: SubjectTranscriptionService =
    (grant: ValidatedJwtAuthorizationGrant) => ZIO.some(DomainRules.namespacedSubject(grant))

  /** Users this AS already knows, by the name their domain gives them, e.g. from account linking. Anyone else is
    * refused.
    */
  def fromTable(entries: Map[(DomainId, Subject), Subject]): SubjectTranscriptionService =
    (grant: ValidatedJwtAuthorizationGrant) => ZIO.succeed(entries.get((grant.domain.id, grant.claims.subject)))

  val namespacedLayer: ULayer[SubjectTranscriptionService] = ZLayer.succeed(namespaced)
}
