package identitychaining.clientauth.persistence

import cats.effect.{IO, Resource}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.{ClientRepository, ClientRepositorySuite}
import identitychaining.testkit.RegistrationRows.insertClients
import identitychaining.testkit.TestValues.valid
import identitychaining.testkit.{CatsDatabase, ClientRepositoryCases, PostgresSuite, RegistrationRows}

class DoobieClientRepositorySuite extends ClientRepositorySuite with PostgresSuite {
  protected def repositoryOf(clients: List[RegisteredClient]): Resource[IO, Either[String, ClientRepository[IO]]] =
    CatsDatabase.doobie(insertClients(clients))(DoobieClientRepository(_))

  test("does not find a disabled client") {
    val client  = ClientRepositoryCases.registered.head
    val disable = RegistrationRows.update("UPDATE registered_client SET disabled_at = now()")
    CatsDatabase
      .doobie { connection => insertClients(List(client))(connection); disable(connection) }(DoobieClientRepository(_))
      .use(repository => valid(repository).find(client.id).map(found => assertEquals(found.map(_.id), None)))
  }
}
