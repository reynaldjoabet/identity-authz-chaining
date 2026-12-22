package identitychaining.clientauth.persistence

import io.getquill.*
import io.getquill.jdbczio.Quill
import zio.{UIO, URLayer, ZIO, ZLayer}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.ClientRepository
import identitychaining.core.domain.*
import identitychaining.postgres.QuillCodecs.given

/** The [[identitychaining.clientauth.service.ClientRepository]] on PostgreSQL, with Quill, which writes the SQL while
  * compiling. A disabled client is not found.
  */
final class QuillClientRepository(quill: Quill.Postgres[SnakeCase]) extends ClientRepository {
  import quill.*

  private inline def clients = quote(querySchema[RegisteredClientRow]("registered_client"))

  def find(id: ClientId): UIO[Option[RegisteredClient]] =
    run(quote(clients.filter(c => c.clientId == lift(id) && sql"disabled_at IS NULL".as[Boolean])))
      .map(_.headOption)
      .flatMap(row => ZIO.foreach(row)(r => ZIO.fromEither(r.toDomain)))
      .orDie
}

object QuillClientRepository {
  val layer: URLayer[Quill.Postgres[SnakeCase], ClientRepository] = ZLayer.fromFunction(QuillClientRepository(_))
}
