package identitychaining.zio.clientauth.service

import zio.UIO

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.core.domain.*

/** The clients registered with this AS, looked up by id.
  *
  * Back it with whatever holds the registrations, such as a database or a dynamic client registration service (RFC
  * 7591); [[identitychaining.zio.clientauth.persistence.InMemoryClientRepository]] is for clients fixed in
  * configuration. An id names at most one client. A store that cannot be reached is a defect (`orDie`): the request
  * fails with a 500.
  */
trait ClientRepository {

  /** The registration of `id`, or None if no client has that id. */
  def find(id: ClientId): UIO[Option[RegisteredClient]]
}
