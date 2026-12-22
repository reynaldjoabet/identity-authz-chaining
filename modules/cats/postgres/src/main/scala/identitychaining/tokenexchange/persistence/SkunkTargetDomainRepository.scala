package identitychaining.tokenexchange.persistence

import cats.effect.{MonadCancelThrow, Resource}
import cats.syntax.all.*
import skunk.codec.all.text
import skunk.syntax.all.*
import skunk.{Query, Session}

import identitychaining.core.domain.*
import identitychaining.postgres.SkunkCodecs.textList
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TargetDomainRepository

/** The [[identitychaining.tokenexchange.service.TargetDomainRepository]] on PostgreSQL, with skunk. */
final class SkunkTargetDomainRepository[F[_]: MonadCancelThrow](sessions: Resource[F, Session[F]])
    extends TargetDomainRepository[F] {
  import SkunkTargetDomainRepository.*

  def forResource(resource: ResourceUri): F[Option[TargetDomain]] = find(byResource, resource)
  def forAudience(audience: Audience): F[Option[TargetDomain]]    = find(byAudience, audience)

  private def find(query: Query[String, TargetDomainRow], name: String): F[Option[TargetDomain]] =
    sessions.use(_.option(query)(name)).flatMap(_.traverse(_.toDomain.liftTo[F]))
}

object SkunkTargetDomainRepository {
  private val row =
    (text *: text *: text.opt *: textList.opt *: textList.opt *: textList *: textList *: textList).to[TargetDomainRow]

  private val byResource: Query[String, TargetDomainRow] =
    sql"""
      SELECT id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims, resources, audiences
      FROM named_target_domain
      WHERE id = (SELECT domain_id FROM target_domain_resource WHERE resource = $text)
    """.query(row)

  private val byAudience: Query[String, TargetDomainRow] =
    sql"""
      SELECT id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims, resources, audiences
      FROM named_target_domain
      WHERE id = (SELECT domain_id FROM target_domain_audience WHERE audience = $text)
    """.query(row)
}
