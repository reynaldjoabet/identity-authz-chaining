package identitychaining.clientauth.persistence

import cats.effect.{IO, Resource}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.{ClientRepository, ClientRepositorySuite}
import identitychaining.testkit.ClientRepositoryCases

class InMemoryClientRepositorySuite extends ClientRepositorySuite {

  protected def repositoryOf(clients: List[RegisteredClient]): Resource[IO, Either[String, ClientRepository[IO]]] =
    Resource.pure(InMemoryClientRepository[IO](clients))

  test("the refusal names the ids registered twice") {
    val client = ClientRepositoryCases.registered.head
    assertEquals(
      InMemoryClientRepository[IO](List(client, client)).left.toOption,
      Some(s"client ids registered more than once: ${client.id}")
    )
  }
}
