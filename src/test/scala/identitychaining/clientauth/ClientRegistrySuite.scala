package identitychaining.clientauth

import cats.effect.IO
import munit.CatsEffectSuite

import identitychaining.model.*
import identitychaining.testkit.TestValues.*

class ClientRegistrySuite extends CatsEffectSuite {

  private val registered = RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash))

  test("inMemory finds a client by id, and nothing for another id") {
    val registry = valid(ClientRegistry.inMemory[IO](List(registered)))
    for {
      found   <- registry.find(clientId)
      missing <- registry.find(ClientId("nobody"))
    } yield {
      assertEquals(found, Some(registered))
      assertEquals(missing, None)
    }
  }

  test("inMemory refuses a client id registered twice") {
    assertEquals(
      ClientRegistry.inMemory[IO](List(registered, registered)).left.toOption,
      Some(s"client ids registered more than once: $clientId")
    )
  }
}
