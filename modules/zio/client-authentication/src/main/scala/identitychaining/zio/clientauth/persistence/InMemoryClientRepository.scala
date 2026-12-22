package identitychaining.zio.clientauth.persistence

import zio.{Layer, UIO, ZIO, ZLayer}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.persistence.ClientsById
import identitychaining.core.domain.*
import identitychaining.zio.clientauth.service.ClientRepository

/** A [[identitychaining.zio.clientauth.service.ClientRepository]] of clients fixed in configuration. */
final class InMemoryClientRepository private (clients: ClientsById) extends ClientRepository {
  def find(id: ClientId): UIO[Option[RegisteredClient]] = ZIO.succeed(clients.find(id))
}

object InMemoryClientRepository {

  /** Refuses two registrations with the same id. */
  def apply(clients: List[RegisteredClient]): Either[String, ClientRepository] =
    ClientsById.from(clients).map(new InMemoryClientRepository(_))

  def layer(clients: List[RegisteredClient]): Layer[String, ClientRepository] =
    ZLayer.fromZIO(ZIO.fromEither(apply(clients)))
}
