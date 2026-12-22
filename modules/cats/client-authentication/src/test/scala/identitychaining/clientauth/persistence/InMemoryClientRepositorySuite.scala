package identitychaining.clientauth.persistence

import cats.effect.IO
import munit.CatsEffectSuite

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.testkit.TestValues.*

class InMemoryClientRepositorySuite extends CatsEffectSuite {

  private val registered = RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash))

  test("inMemory finds a client by id, and nothing for another id") {
    val repository = valid(InMemoryClientRepository[IO](List(registered)))
    for {
      found   <- repository.find(clientId)
      missing <- repository.find(ClientId("nobody"))
    } yield {
      assertEquals(found, Some(registered))
      assertEquals(missing, None)
    }
  }

  test("inMemory refuses a client id registered twice") {
    assertEquals(
      InMemoryClientRepository[IO](List(registered, registered)).left.toOption,
      Some(s"client ids registered more than once: $clientId")
    )
  }
}
