package identitychaining.jwtgrant.persistence

import cats.effect.MonadCancelThrow
import cats.syntax.all.*
import io.github.iltotore.iron.doobie.given
import org.typelevel.doobie.*
import org.typelevel.doobie.implicits.*

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.TrustedDomainRepository
import identitychaining.postgres.DoobieCodecs.given

/** The [[identitychaining.jwtgrant.service.TrustedDomainRepository]] on PostgreSQL, with doobie. */
final class DoobieTrustedDomainRepository[F[_]: MonadCancelThrow](transactor: Transactor[F])
    extends TrustedDomainRepository[F] {

  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]] =
    sql"""
      SELECT id, issuer, jwks::text, jwks_uri, issuer_metadata, jwt_type, scopes, resources, copy_claims
      FROM trusted_domain
      WHERE issuer = $issuer
    """.query[TrustedDomainRow].option.transact(transactor).flatMap(_.traverse(_.toDomain.liftTo[F]))
}
