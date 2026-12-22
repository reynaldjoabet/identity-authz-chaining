package identitychaining.clientauth.persistence

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.{DbCodec, sql}
import zio.{UIO, URLayer, ZIO, ZLayer}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.ClientRepository
import identitychaining.core.domain.*
import identitychaining.postgres.MagnumCodecs.given

/** The [[identitychaining.clientauth.service.ClientRepository]] on PostgreSQL, with Magnum. A disabled client is not
  * found.
  */
final class MagnumClientRepository(transactor: TransactorZIO) extends ClientRepository {
  import MagnumClientRepository.given

  def find(id: ClientId): UIO[Option[RegisteredClient]] =
    transactor
      .connect(sql"""
        SELECT client_id, secret_sha256, allow_post, jwks::text, jwks_uri, issuer_metadata
        FROM registered_client
        WHERE client_id = $id AND disabled_at IS NULL
      """.query[RegisteredClientRow].run().headOption)
      .flatMap(row => ZIO.foreach(row)(r => ZIO.fromEither(r.toDomain)))
      .orDie
}

object MagnumClientRepository {
  private given DbCodec[RegisteredClientRow] = DbCodec.derived

  val layer: URLayer[TransactorZIO, ClientRepository] = ZLayer.fromFunction(MagnumClientRepository(_))
}
