package identitychaining.clientauth.persistence

import cats.effect.{MonadCancelThrow, Resource}
import cats.syntax.all.*
import io.github.iltotore.iron.skunk.given
import skunk.codec.all.bool
import skunk.syntax.all.*
import skunk.{Query, Session}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.ClientRepository
import identitychaining.core.domain.*
import identitychaining.postgres.SkunkCodecs.{given, *}

/** The [[identitychaining.clientauth.service.ClientRepository]] on PostgreSQL, with skunk. A disabled client is not
  * found.
  *
  * @param sessions
  *   a pool, such as `Session.Builder[F].pooled` gives
  */
final class SkunkClientRepository[F[_]: MonadCancelThrow](sessions: Resource[F, Session[F]])
    extends ClientRepository[F] {
  import SkunkClientRepository.byId

  def find(id: ClientId): F[Option[RegisteredClient]] =
    sessions.use(_.option(byId)(id)).flatMap(_.traverse(_.toDomain.liftTo[F]))
}

object SkunkClientRepository {
  private val row =
    (column[ClientId] *: secretHash.opt *: bool *: jwks.opt *: column[HttpsUrl].opt *: column[IssuerId].opt)
      .to[RegisteredClientRow]

  private val byId: Query[ClientId, RegisteredClientRow] =
    sql"""
      SELECT client_id, secret_sha256, allow_post, jwks::text, jwks_uri, issuer_metadata
      FROM registered_client
      WHERE client_id = ${column[ClientId]} AND disabled_at IS NULL
    """.query(row)
}
