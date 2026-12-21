package identitychaining.clientauth.service.ports

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.core.domain.*

/** The clients registered with this AS, looked up by id.
  *
  * Back it with whatever holds the registrations, such as a database or a dynamic client registration service (RFC
  * 7591); [[identitychaining.clientauth.persistence.InMemoryClientRepository]] is for clients fixed in configuration.
  * An id names at most one client.
  */
trait ClientRepository[F[_]] {

  /** The registration of `id`, or None if no client has that id. */
  def find(id: ClientId): F[Option[RegisteredClient]]
}
