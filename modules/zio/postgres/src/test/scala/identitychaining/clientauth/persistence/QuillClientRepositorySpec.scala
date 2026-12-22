package identitychaining.clientauth.persistence

import zio.{Scope, URIO}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.{ClientRepository, ClientRepositorySpec}
import identitychaining.testkit.RegistrationRows.insertClients
import identitychaining.testkit.ZioDatabase

object QuillClientRepositorySpec extends ClientRepositorySpec("QuillClientRepository") {
  protected def repositoryOf(clients: List[RegisteredClient]): URIO[Scope, Either[String, ClientRepository]] =
    ZioDatabase.quill(insertClients(clients))(QuillClientRepository.layer)
}
