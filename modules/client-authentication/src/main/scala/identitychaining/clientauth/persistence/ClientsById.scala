package identitychaining.clientauth.persistence

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.core.domain.*

/** Clients fixed in configuration, for the `InMemoryClientRepository` of each effect library. */
private[identitychaining] final class ClientsById private (clients: Map[ClientId, RegisteredClient]) {
  def find(id: ClientId): Option[RegisteredClient] = clients.get(id)
}

private[identitychaining] object ClientsById {

  /** Refuses two registrations with the same id. */
  def from(clients: List[RegisteredClient]): Either[String, ClientsById] = {
    val duplicates = clients.groupBy(_.id).collect { case (id, rs) if rs.sizeIs > 1 => id: String }.toList.sorted
    Either.cond(
      duplicates.isEmpty,
      ClientsById(clients.map(c => c.id -> c).toMap),
      s"client ids registered more than once: ${duplicates.mkString(", ")}"
    )
  }
}
