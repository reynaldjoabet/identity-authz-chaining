package identitychaining.testkit

import cats.effect.IO

import identitychaining.config.ClientAuthenticationConfig
import identitychaining.model.*
import identitychaining.model.clientauth.{RegisteredClient, RegisteredCredential}
import identitychaining.repository.ClientRepository
import identitychaining.service.clientauth.{ClientAuthenticationService, RegisteredClientAuthenticationService}
import identitychaining.service.jwt.ReplayProtectionService
import identitychaining.service.keys.KeyResolutionService
import identitychaining.testkit.TestValues.*

/** What both authorization servers' tests need: the registered clients of [[TestValues]], authenticated. */
object ServerTestValues {

  /** The authenticator of an AS whose clients are [[TestValues.clientId]], with its secret, and `extra`. */
  def clientsAt(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      extra: RegisteredClient*
  ): IO[ClientAuthenticationService[IO]] =
    ReplayProtectionService.inMemory[IO].map { replay =>
      val repository = valid(
        ClientRepository.inMemory[IO](
          RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)) :: extra.toList
        )
      )
      new RegisteredClientAuthenticationService[IO](
        ClientAuthenticationConfig(issuer, tokenEndpoint),
        repository,
        KeyResolutionService.static[IO],
        replay
      )
    }
}
