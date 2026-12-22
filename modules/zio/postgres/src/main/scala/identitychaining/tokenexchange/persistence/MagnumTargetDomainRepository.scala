package identitychaining.tokenexchange.persistence

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.PgCodec.given
import com.augustnagro.magnum.{DbCodec, sql, Frag}
import zio.{UIO, URLayer, ZIO, ZLayer}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TargetDomainRepository
import identitychaining.core.domain.*

/** The [[identitychaining.tokenexchange.service.TargetDomainRepository]] on PostgreSQL, with Magnum. */
final class MagnumTargetDomainRepository(transactor: TransactorZIO) extends TargetDomainRepository {
  import MagnumTargetDomainRepository.given

  def forResource(resource: ResourceUri): UIO[Option[TargetDomain]] =
    find(sql"id = (SELECT domain_id FROM target_domain_resource WHERE resource = ${resource: String})")

  def forAudience(audience: Audience): UIO[Option[TargetDomain]] =
    find(sql"id = (SELECT domain_id FROM target_domain_audience WHERE audience = ${audience: String})")

  private def find(condition: Frag): UIO[Option[TargetDomain]] =
    transactor
      .connect(sql"""
        SELECT id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims, resources, audiences
        FROM named_target_domain
        WHERE $condition
      """.query[TargetDomainRow].run().headOption)
      .flatMap(row => ZIO.foreach(row)(r => ZIO.fromEither(r.toDomain)))
      .orDie
}

object MagnumTargetDomainRepository {
  private given DbCodec[TargetDomainRow] = DbCodec.derived

  val layer: URLayer[TransactorZIO, TargetDomainRepository] = ZLayer.fromFunction(MagnumTargetDomainRepository(_))
}
