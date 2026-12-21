package identitychaining.repository

import cats.effect.IO
import munit.CatsEffectSuite

import identitychaining.model.*
import identitychaining.model.clientauth.{RegisteredClient, RegisteredCredential}
import identitychaining.testkit.TestValues.*

class ClientRepositorySuite extends CatsEffectSuite {

  private val registered = RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash))

  test("inMemory finds a client by id, and nothing for another id") {
    val repository = valid(ClientRepository.inMemory[IO](List(registered)))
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
      ClientRepository.inMemory[IO](List(registered, registered)).left.toOption,
      Some(s"client ids registered more than once: $clientId")
    )
  }
}
