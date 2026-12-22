package identitychaining.jwtgrant.persistence

import cats.effect.{MonadCancelThrow, Resource}
import cats.syntax.all.*
import skunk.codec.all.text
import skunk.syntax.all.*
import skunk.{Query, Session}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.TrustedDomainRepository
import identitychaining.postgres.SkunkCodecs.textList

/** The [[identitychaining.jwtgrant.service.TrustedDomainRepository]] on PostgreSQL, with skunk. */
final class SkunkTrustedDomainRepository[F[_]: MonadCancelThrow](sessions: Resource[F, Session[F]])
    extends TrustedDomainRepository[F] {
  import SkunkTrustedDomainRepository.byIssuer

  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]] =
    sessions.use(_.option(byIssuer)(issuer)).flatMap(_.traverse(_.toDomain.liftTo[F]))
}

object SkunkTrustedDomainRepository {
  private val row =
    (text *: text *: text.opt *: text.opt *: text.opt *: text.opt *: textList.opt *: textList.opt *: textList)
      .to[TrustedDomainRow]

  private val byIssuer: Query[String, TrustedDomainRow] =
    sql"""
      SELECT id, issuer, jwks::text, jwks_uri, issuer_metadata, jwt_type, scopes, resources, copy_claims
      FROM trusted_domain
      WHERE issuer = $text
    """.query(row)
}
