package identitychaining.tokenexchange.persistence

import cats.effect.MonadCancelThrow
import cats.syntax.all.*
import io.github.iltotore.iron.doobie.given
import org.typelevel.doobie.*
import org.typelevel.doobie.implicits.*

import identitychaining.core.domain.*
import identitychaining.postgres.DoobieCodecs.given
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TargetDomainRepository

/** The [[identitychaining.tokenexchange.service.TargetDomainRepository]] on PostgreSQL, with doobie. */
final class DoobieTargetDomainRepository[F[_]: MonadCancelThrow](transactor: Transactor[F])
    extends TargetDomainRepository[F] {

  def forResource(resource: ResourceUri): F[Option[TargetDomain]] =
    find(fr"id = (SELECT domain_id FROM target_domain_resource WHERE resource = $resource)")

  def forAudience(audience: Audience): F[Option[TargetDomain]] =
    find(fr"id = (SELECT domain_id FROM target_domain_audience WHERE audience = $audience)")

  private def find(condition: Fragment): F[Option[TargetDomain]] =
    sql"""
      SELECT id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims, resources, audiences
      FROM named_target_domain
      WHERE $condition
    """.query[TargetDomainRow].option.transact(transactor).map(_.map(_.toDomain))
}
