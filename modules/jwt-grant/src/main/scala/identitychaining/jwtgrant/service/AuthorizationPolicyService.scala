package identitychaining.jwtgrant.service

import cats.Applicative
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.{GrantedAccess, PolicyDenial, ValidatedJwtAuthorizationGrant}

/** Local policy at the AS of domain B: what a chained user may do here. */
trait AuthorizationPolicyService[F[_]] {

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
  ): F[Either[PolicyDenial, GrantedAccess]]
}

object AuthorizationPolicyService {

  /** The trusted domain's limits: the scope is what was asked for, within the grant's scope and the domain's (RFC 10092
    * section 2.5, "controlling scope"); nothing asked for means all of that. If neither the grant nor the domain lists
    * scopes, nobody granted any, so a request for one is refused. An empty result is refused rather than issued without
    * a scope. The resource must be one of the domain's, if it lists any. The domain's `copyClaims` are copied from the
    * grant.
    */
  def domainLimits[F[_]: Applicative]: AuthorizationPolicyService[F] =
    (
        grant: ValidatedJwtAuthorizationGrant,
        subject: Subject,
        requested: Option[Set[Scope]],
        resource: ResourceUri
    ) => {
      val domain  = grant.domain
      val ceiling = (grant.claims.scope, domain.scopes) match {
        case (Some(g), Some(d)) => Some(g.intersect(d))
        case (g, d)             => g.orElse(d)
      }
      val granted  = requested.fold(ceiling)(r => Some(r.intersect(ceiling.getOrElse(Set.empty))))
      val decision = for {
        _ <- Either.cond(domain.resources.forall(_.contains(resource)), (), PolicyDenial.ResourceRefused(resource))
        _ <- Either.cond(!granted.exists(_.isEmpty), (), PolicyDenial.ScopeRefused)
      } yield GrantedAccess(
        subject,
        granted,
        resource,
        grant.claims.claims.filter { case (k, _) => domain.copyClaims.contains(k) }
      )
      decision.pure[F]
    }
}
