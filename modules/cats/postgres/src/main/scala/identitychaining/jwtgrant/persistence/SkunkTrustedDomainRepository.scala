package identitychaining.jwtgrant.persistence

import cats.effect.{MonadCancelThrow, Resource}
import cats.syntax.all.*
import io.github.iltotore.iron.skunk.given
import skunk.codec.all.text
import skunk.syntax.all.*
import skunk.{Query, Session}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.TrustedDomainRepository
import identitychaining.postgres.SkunkCodecs.{given, *}

/** The [[identitychaining.jwtgrant.service.TrustedDomainRepository]] on PostgreSQL, with skunk. */
final class SkunkTrustedDomainRepository[F[_]: MonadCancelThrow](sessions: Resource[F, Session[F]])
    extends TrustedDomainRepository[F] {
  import SkunkTrustedDomainRepository.byIssuer

  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]] =
    sessions.use(_.option(byIssuer)(issuer)).flatMap(_.traverse(_.toDomain.liftTo[F]))
}

object SkunkTrustedDomainRepository {
  private val row =
    (column[DomainId] *: column[IssuerId] *: jwks.opt *: column[HttpsUrl].opt *: column[IssuerId].opt *: text.opt *:
      listOf[Scope].opt *: listOf[ResourceUri].opt *: listOf[ExtraClaimName])
      .to[TrustedDomainRow]

  private val byIssuer: Query[IssuerId, TrustedDomainRow] =
    sql"""
      SELECT id, issuer, jwks::text, jwks_uri, issuer_metadata, jwt_type, scopes, resources, copy_claims
      FROM trusted_domain
      WHERE issuer = ${column[IssuerId]}
    """.query(row)
}
