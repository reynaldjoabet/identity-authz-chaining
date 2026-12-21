package identitychaining.redemption

import cats.Applicative
import cats.syntax.all.*

import identitychaining.model.*

/** What the access token allows. */
final case class GrantedAccess(
    subject: Subject,
    scope: Option[Set[Scope]],
    resource: Option[ResourceUri],
    claims: Map[ExtraClaimName, AnyRef]
)

/** Why local policy refused. RFC 10092 section 2.4.2 lets B's AS deny by policy. */
enum PolicyDenial derives CanEqual {

  /** `invalid_grant`, e.g. this user may not come in from that domain. */
  case Denied(reason: String)

  /** `invalid_scope`: nothing of what was asked for may be granted. */
  case ScopeRefused

  /** `invalid_target`: this domain's users may not get tokens for this resource. */
  case ResourceRefused(resource: ResourceUri)
}

/** Local policy at the AS of domain B: what a chained user may do here. */
trait AccessPolicy[F[_]] {

  /** @param requested
    *   the request's `scope` parameter, if sent
    */
  def decide(
      grant: ValidatedGrant,
      subject: Subject,
      requested: Option[Set[Scope]],
      resource: Option[ResourceUri]
  ): F[Either[PolicyDenial, GrantedAccess]]
}

object AccessPolicy {

  /** The trusted domain's limits: the scope is what was asked for, within the grant's scope and the domain's (RFC 10092
    * section 2.5, "controlling scope"); nothing asked for means all of that. An empty result is refused rather than
    * issued without a scope. The resource must be one of the domain's, if it lists any. The domain's `copyClaims` are
    * copied from the grant.
    */
  def domainLimits[F[_]: Applicative]: AccessPolicy[F] =
    (grant: ValidatedGrant, subject: Subject, requested: Option[Set[Scope]], resource: Option[ResourceUri]) => {
      val domain  = grant.domain
      val ceiling = (grant.claims.scope, domain.scopes) match {
        case (Some(g), Some(d)) => Some(g.intersect(d))
        case (g, d)             => g.orElse(d)
      }
      val granted = (requested, ceiling) match {
        case (Some(r), Some(c)) => Some(r.intersect(c))
        case (r, c)             => r.orElse(c)
      }
      val decision = for {
        _ <- resource.traverse_ { r =>
          Either.cond(domain.resources.forall(_.contains(r)), (), PolicyDenial.ResourceRefused(r))
        }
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
