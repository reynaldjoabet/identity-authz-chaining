package identitychaining.jwtgrant.persistence

import io.getquill.*
import io.getquill.jdbczio.Quill
import zio.{UIO, URLayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.TrustedDomainRepository
import identitychaining.postgres.QuillCodecs.given

/** The [[identitychaining.jwtgrant.service.TrustedDomainRepository]] on PostgreSQL, with Quill, which writes the SQL
  * while compiling.
  */
final class QuillTrustedDomainRepository(quill: Quill.Postgres[SnakeCase]) extends TrustedDomainRepository {
  import quill.*

  private inline def domains = quote(querySchema[TrustedDomainRow]("trusted_domain"))

  def forIssuer(issuer: IssuerId): UIO[Option[TrustedDomain]] =
    run(quote(domains.filter(_.issuer == lift(issuer))))
      .map(_.headOption)
      .flatMap(row => ZIO.foreach(row)(r => ZIO.fromEither(r.toDomain)))
      .orDie
}

object QuillTrustedDomainRepository {
  val layer: URLayer[Quill.Postgres[SnakeCase], TrustedDomainRepository] =
    ZLayer.fromFunction(QuillTrustedDomainRepository(_))
}
