package identitychaining.clientauth.persistence

import cats.Applicative
import cats.syntax.all.*

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.ports.ClientRepository
import identitychaining.core.domain.*

/** A [[identitychaining.clientauth.service.ports.ClientRepository]] of clients fixed in configuration. */
final class InMemoryClientRepository[F[_]: Applicative] private (clients: List[RegisteredClient])
    extends ClientRepository[F] {
  private val byId = clients.map(c => c.id -> c).toMap

  def find(id: ClientId): F[Option[RegisteredClient]] = byId.get(id).pure[F]
}

object InMemoryClientRepository {

  /** Refuses two registrations with the same id. */
  def apply[F[_]: Applicative](clients: List[RegisteredClient]): Either[String, ClientRepository[F]] = {
    val duplicates = clients.groupBy(_.id).collect { case (id, rs) if rs.sizeIs > 1 => id: String }.toList.sorted
    Either.cond(
      duplicates.isEmpty,
      new InMemoryClientRepository[F](clients),
      s"client ids registered more than once: ${duplicates.mkString(", ")}"
    )
  }
}
