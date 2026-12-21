package identitychaining.testkit

import cats.effect.IO

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.clientauth.persistence.InMemoryClientRepository
import identitychaining.clientauth.service.{ClientAuthenticationService, RegisteredClientAuthenticationService}
import identitychaining.core.domain.*
import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.testkit.TestValues.*

/** What both authorization servers' tests need: the registered clients of [[TestValues]], authenticated. */
object ServerTestValues {

  /** The authenticator of an AS whose clients are [[TestValues.clientId]], with its secret, and `extra`. */
  def clientsAt(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      extra: RegisteredClient*
  ): IO[ClientAuthenticationService[IO]] =
    InMemoryReplayProtectionService.make[IO].map { replay =>
      val repository = valid(
        InMemoryClientRepository[IO](
          RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)) :: extra.toList
        )
      )
      new RegisteredClientAuthenticationService[IO](
        ClientAuthenticationConfig(issuer, tokenEndpoint),
        repository,
        StaticKeyResolutionService[IO](),
        replay
      )
    }
}
