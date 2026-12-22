package identitychaining.zio.jwtgrant.service

import zio.{IO, ULayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.{GrantedAccess, PolicyDenial, ValidatedJwtAuthorizationGrant}
import identitychaining.jwtgrant.service.DomainRules

/** Local policy at the AS of domain B: what a chained user may do here. */
trait AuthorizationPolicyService {

  /** @param requested
    *   the request's `scope` parameter, if sent
    * @param resource
    *   what the access token is for: the request's `resource`, or the config's default audience
    */
  def decide(
      grant: ValidatedJwtAuthorizationGrant,
      subject: Subject,
      requested: Option[Set[Scope]],
      resource: ResourceUri
  ): IO[PolicyDenial, GrantedAccess]
}

object AuthorizationPolicyService {

  /** The trusted domain's limits: the scope is what was asked for, within the grant's scope and the domain's (RFC 10092
    * section 2.5, "controlling scope"); nothing asked for means all of that. If neither the grant nor the domain lists
    * scopes, nobody granted any, so a request for one is refused. An empty result is refused rather than issued without
    * a scope. The resource must be one of the domain's, if it lists any. The domain's `copyClaims` are copied from the
    * grant.
    */
  val domainLimits: AuthorizationPolicyService =
    (
        grant: ValidatedJwtAuthorizationGrant,
        subject: Subject,
        requested: Option[Set[Scope]],
        resource: ResourceUri
    ) => ZIO.fromEither(DomainRules.limitAccess(grant, subject, requested, resource))

  val domainLimitsLayer: ULayer[AuthorizationPolicyService] = ZLayer.succeed(domainLimits)
}
