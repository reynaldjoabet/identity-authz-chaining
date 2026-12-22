package identitychaining.tokenexchange.persistence

import io.getquill.*
import io.getquill.jdbczio.Quill
import zio.{Task, UIO, URLayer, ZIO, ZLayer}

import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TargetDomainRepository
import identitychaining.core.domain.*

/** The [[identitychaining.tokenexchange.service.TargetDomainRepository]] on PostgreSQL, with Quill, which writes the
  * SQL while compiling.
  */
final class QuillTargetDomainRepository(quill: Quill.Postgres[SnakeCase]) extends TargetDomainRepository {
  import QuillTargetDomainRepository.*
  import quill.*

  private inline def domains   = quote(querySchema[TargetDomainRow]("named_target_domain"))
  private inline def resources = quote(querySchema[ResourceRow]("target_domain_resource"))
  private inline def audiences = quote(querySchema[AudienceRow]("target_domain_audience"))

  def forResource(resource: ResourceUri): UIO[Option[TargetDomain]] =
    toDomain(run(quote {
      for {
        name   <- resources.filter(_.resource == lift(resource: String))
        domain <- domains.join(_.id == name.domainId)
      } yield domain
    }))

  def forAudience(audience: Audience): UIO[Option[TargetDomain]] =
    toDomain(run(quote {
      for {
        name   <- audiences.filter(_.audience == lift(audience: String))
        domain <- domains.join(_.id == name.domainId)
      } yield domain
    }))

  private def toDomain(rows: Task[List[TargetDomainRow]]): UIO[Option[TargetDomain]] =
    rows
      .map(_.headOption)
      .flatMap(row => ZIO.foreach(row)(r => ZIO.fromEither(r.toDomain)))
      .orDie
}

object QuillTargetDomainRepository {
  private final case class ResourceRow(resource: String, domainId: String)
  private final case class AudienceRow(audience: String, domainId: String)

  val layer: URLayer[Quill.Postgres[SnakeCase], TargetDomainRepository] =
    ZLayer.fromFunction(QuillTargetDomainRepository(_))
}
