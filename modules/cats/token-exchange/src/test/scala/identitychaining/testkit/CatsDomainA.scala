package identitychaining.testkit

import cats.effect.IO

import identitychaining.core.domain.keys.KeySource
import identitychaining.core.inmemory.StaticKeyResolutionService
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.persistence.InMemoryTargetDomainRepository
import identitychaining.tokenexchange.service.{
  ClaimsTranscriptionService,
  JwtAuthorizationGrantIssuanceService,
  SelfIssuedAccessTokenValidationService,
  TokenExchangeService
}
import identitychaining.testkit.CatsClients.*
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.TestValues.*

/** The AS of domain A, wired as in production, with `client-a` registered and domain B as its target. */
object CatsDomainA {

  def tokenExchangeService(
      config: TokenExchangeConfig = tokenExchangeConfig,
      targets: List[TargetDomain] = List(targetB),
      transcription: ClaimsTranscriptionService[IO] = ClaimsTranscriptionService.forwardConfigured[IO],
      requireSameClient: Boolean = true
  ): IO[TokenExchangeService[IO]] =
    clientsAt(aIssuer, aTokenEndpoint).map { clients =>
      TokenExchangeService[IO](
        config,
        clients,
        valid(InMemoryTargetDomainRepository[IO](targets)),
        SelfIssuedAccessTokenValidationService[IO](
          aIssuer,
          KeySource.Static(jwks(aKey)),
          StaticKeyResolutionService[IO](),
          requireSameClient = requireSameClient
        ),
        transcription,
        JwtAuthorizationGrantIssuanceService[IO](config, signingKey(aKey))
      )
    }
}
