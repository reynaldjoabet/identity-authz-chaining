package identitychaining.repository

import cats.Applicative
import cats.syntax.all.*

import identitychaining.model.*
import identitychaining.model.clientauth.RegisteredClient

/** The clients registered with this AS, looked up by id.
  *
  * Back it with whatever holds the registrations, such as a database or a dynamic client registration service (RFC
  * 7591); [[ClientRepository.inMemory]] is for clients fixed in configuration. An id names at most one client.
  */
trait ClientRepository[F[_]] {

  /** The registration of `id`, or None if no client has that id. */
  def find(id: ClientId): F[Option[RegisteredClient]]
}

object ClientRepository {

  /** Clients fixed in configuration. Refuses two registrations with the same id. */
  def inMemory[F[_]: Applicative](clients: List[RegisteredClient]): Either[String, ClientRepository[F]] = {
    val dupes = clients.groupBy(_.id).collect { case (id, rs) if rs.sizeIs > 1 => id: String }.toList.sorted
    Either.cond(
      dupes.isEmpty, {
        val byId = clients.map(c => c.id -> c).toMap
        (id: ClientId) => byId.get(id).pure[F]
      },
      s"client ids registered more than once: ${dupes.mkString(", ")}"
    )
  }
}
