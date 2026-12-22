package identitychaining.clientauth.persistence

import java.sql.Connection
import zio.test.{Spec, ZIOSpecDefault, assertTrue}
import zio.{Scope, URIO, ZIO}

import identitychaining.clientauth.service.ClientRepository
import identitychaining.testkit.TestValues.valid
import identitychaining.testkit.{ClientRepositoryCases, RegistrationRows, ZioDatabase}

object DisabledClientSpec extends ZIOSpecDefault {
  private val client = ClientRepositoryCases.registered.head

  private def write(connection: Connection): Unit = {
    RegistrationRows.insertClients(List(client))(connection)
    RegistrationRows.update("UPDATE registered_client SET disabled_at = now()")(connection)
  }

  private def finds(repository: URIO[Scope, Either[String, ClientRepository]]) =
    ZIO.scoped(repository.map(valid).flatMap(_.find(client.id))).map(_.isDefined)

  def spec: Spec[Any, Any] = suite("A disabled client is not found")(
    test("by Magnum")(finds(ZioDatabase.magnum(write)(MagnumClientRepository.layer)).map(found => assertTrue(!found))),
    test("by Quill")(finds(ZioDatabase.quill(write)(QuillClientRepository.layer)).map(found => assertTrue(!found)))
  )
}
