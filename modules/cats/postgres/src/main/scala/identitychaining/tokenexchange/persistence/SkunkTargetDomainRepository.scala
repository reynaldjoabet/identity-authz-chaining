package identitychaining.tokenexchange.persistence

import cats.effect.{MonadCancelThrow, Resource}
import cats.syntax.all.*
import io.github.iltotore.iron.skunk.given
import skunk.syntax.all.*
import skunk.{Query, Session}

import identitychaining.core.domain.*
import identitychaining.postgres.SkunkCodecs.{given, *}
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TargetDomainRepository

/** The [[identitychaining.tokenexchange.service.TargetDomainRepository]] on PostgreSQL, with skunk. */
final class SkunkTargetDomainRepository[F[_]: MonadCancelThrow](sessions: Resource[F, Session[F]])
    extends TargetDomainRepository[F] {
  import SkunkTargetDomainRepository.*

  def forResource(resource: ResourceUri): F[Option[TargetDomain]] = find(byResource, resource)
  def forAudience(audience: Audience): F[Option[TargetDomain]]    = find(byAudience, audience)

  private def find[A](query: Query[A, TargetDomainRow], name: A): F[Option[TargetDomain]] =
    sessions.use(_.option(query)(name)).map(_.map(_.toDomain))
}

object SkunkTargetDomainRepository {
  private val row =
    (column[DomainId] *: column[IssuerId] *: column[HttpsUrl].opt *: listOf[ClientId].opt *: listOf[Scope].opt *:
      listOf[ExtraClaimName] *: listOf[ResourceUri] *: listOf[Audience]).to[TargetDomainRow]

  private val byResource: Query[ResourceUri, TargetDomainRow] =
    sql"""
      SELECT id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims, resources, audiences
      FROM named_target_domain
      WHERE id = (SELECT domain_id FROM target_domain_resource WHERE resource = ${column[ResourceUri]})
    """.query(row)

  private val byAudience: Query[Audience, TargetDomainRow] =
    sql"""
      SELECT id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims, resources, audiences
      FROM named_target_domain
      WHERE id = (SELECT domain_id FROM target_domain_audience WHERE audience = ${column[Audience]})
    """.query(row)
}
