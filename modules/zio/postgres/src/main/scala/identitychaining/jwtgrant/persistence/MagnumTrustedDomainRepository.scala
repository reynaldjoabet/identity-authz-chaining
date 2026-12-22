package identitychaining.jwtgrant.persistence

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.PgCodec.given
import com.augustnagro.magnum.{DbCodec, sql}
import zio.{UIO, URLayer, ZIO, ZLayer}

import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.TrustedDomainRepository
import identitychaining.core.domain.*

/** The [[identitychaining.jwtgrant.service.TrustedDomainRepository]] on PostgreSQL, with Magnum. */
final class MagnumTrustedDomainRepository(transactor: TransactorZIO) extends TrustedDomainRepository {
  import MagnumTrustedDomainRepository.given

  def forIssuer(issuer: IssuerId): UIO[Option[TrustedDomain]] =
    transactor
      .connect(sql"""
        SELECT id, issuer, jwks::text, jwks_uri, issuer_metadata, jwt_type, scopes, resources, copy_claims
        FROM trusted_domain
        WHERE issuer = ${issuer: String}
      """.query[TrustedDomainRow].run().headOption)
      .flatMap(row => ZIO.foreach(row)(r => ZIO.fromEither(r.toDomain)))
      .orDie
}

object MagnumTrustedDomainRepository {
  private given DbCodec[TrustedDomainRow] = DbCodec.derived

  val layer: URLayer[TransactorZIO, TrustedDomainRepository] = ZLayer.fromFunction(MagnumTrustedDomainRepository(_))
}
