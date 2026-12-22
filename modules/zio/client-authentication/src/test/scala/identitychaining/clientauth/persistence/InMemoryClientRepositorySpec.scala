package identitychaining.clientauth.persistence

import zio.{Scope, URIO, ZIO}

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.clientauth.service.{ClientRepository, ClientRepositorySpec}

object InMemoryClientRepositorySpec extends ClientRepositorySpec("InMemoryClientRepository") {

  protected def repositoryOf(clients: List[RegisteredClient]): URIO[Scope, Either[String, ClientRepository]] =
    ZIO.succeed(InMemoryClientRepository(clients))
}
