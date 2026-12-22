package identitychaining.clientauth.persistence

import cats.Applicative
import cats.syntax.all.*

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.ClientRepository
import identitychaining.core.domain.*

/** A [[identitychaining.clientauth.service.ClientRepository]] of clients fixed in configuration. */
final class InMemoryClientRepository[F[_]: Applicative] private (clients: ClientsById) extends ClientRepository[F] {
  def find(id: ClientId): F[Option[RegisteredClient]] = clients.find(id).pure[F]
}

object InMemoryClientRepository {

  /** Refuses two registrations with the same id. */
  def apply[F[_]: Applicative](clients: List[RegisteredClient]): Either[String, ClientRepository[F]] =
    ClientsById.from(clients).map(new InMemoryClientRepository[F](_))
}
