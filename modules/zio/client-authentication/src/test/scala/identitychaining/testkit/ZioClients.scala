package identitychaining.testkit

import zio.UIO

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.clientauth.persistence.InMemoryClientRepository
import identitychaining.clientauth.service.{ClientAuthenticationService, RegisteredClientAuthenticationService}
import identitychaining.core.domain.*
import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.testkit.TestValues.*

/** What both authorization servers' tests need: the registered clients, authenticated. */
object ZioClients {

  /** The authenticator of an AS whose clients are [[identitychaining.testkit.TestValues.clientId]], with its secret. */
  def clientsAt(issuer: IssuerId, tokenEndpoint: HttpsUrl): UIO[ClientAuthenticationService] =
    InMemoryReplayProtectionService.make.map { replay =>
      RegisteredClientAuthenticationService(
        ClientAuthenticationConfig(issuer, tokenEndpoint),
        valid(
          InMemoryClientRepository(
            List(RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)))
          )
        ),
        StaticKeyResolutionService,
        replay
      )
    }
}
