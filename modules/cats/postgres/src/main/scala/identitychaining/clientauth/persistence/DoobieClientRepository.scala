package identitychaining.clientauth.persistence

import cats.effect.MonadCancelThrow
import cats.syntax.all.*
import org.typelevel.doobie.*
import org.typelevel.doobie.implicits.*

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.ClientRepository
import identitychaining.core.domain.*

/** The [[identitychaining.clientauth.service.ClientRepository]] on PostgreSQL, with doobie. A disabled client is not
  * found.
  */
final class DoobieClientRepository[F[_]: MonadCancelThrow](transactor: Transactor[F]) extends ClientRepository[F] {

  def find(id: ClientId): F[Option[RegisteredClient]] =
    sql"""
      SELECT client_id, secret_sha256, allow_post, jwks::text, jwks_uri, issuer_metadata
      FROM registered_client
      WHERE client_id = ${id: String} AND disabled_at IS NULL
    """.query[RegisteredClientRow].option.transact(transactor).flatMap(_.traverse(_.toDomain.liftTo[F]))
}
