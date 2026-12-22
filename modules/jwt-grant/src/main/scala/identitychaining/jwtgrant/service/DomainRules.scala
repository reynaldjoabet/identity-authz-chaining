package identitychaining.jwtgrant.service

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.{GrantedAccess, PolicyDenial, ValidatedJwtAuthorizationGrant}

/** The default policy and the default subject names, both taken from the trusted domain a grant comes from. */
private[identitychaining] object DomainRules {

  /** The access the domain's limits leave of what was asked for (see `AuthorizationPolicyService.domainLimits`). */
  def limitAccess(
      grant: ValidatedJwtAuthorizationGrant,
      subject: Subject,
      requested: Option[Set[Scope]],
      resource: ResourceUri
  ): Either[PolicyDenial, GrantedAccess] = {
    val domain  = grant.domain
    val ceiling = (grant.claims.scope, domain.scopes) match {
      case (Some(g), Some(d)) => Some(g.intersect(d))
      case (g, d)             => g.orElse(d)
    }
    val granted = requested.fold(ceiling)(r => Some(r.intersect(ceiling.getOrElse(Set.empty))))
    for {
      _ <- Either.cond(domain.resources.forall(_.contains(resource)), (), PolicyDenial.ResourceRefused(resource))
      _ <- Either.cond(!granted.exists(_.isEmpty), (), PolicyDenial.ScopeRefused)
    } yield GrantedAccess(
      subject,
      granted,
      resource,
      grant.claims.claims.filter { case (k, _) => domain.copyClaims.contains(k) }
    )
  }

  /** `<domain>/<sub>`: a [[identitychaining.core.domain.DomainId]] has no `/`, so two domains' users never share a
    * name.
    */
  def namespacedSubject(grant: ValidatedJwtAuthorizationGrant): Subject =
    Subject.assume(s"${grant.domain.id}/${grant.claims.subject}")
}
