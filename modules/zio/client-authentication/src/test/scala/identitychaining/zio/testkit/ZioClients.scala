package identitychaining.zio.testkit

import zio.UIO

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.testkit.TestValues.*
import identitychaining.zio.clientauth.persistence.InMemoryClientRepository
import identitychaining.zio.clientauth.service.{ClientAuthenticationService, RegisteredClientAuthenticationService}
import identitychaining.zio.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}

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
