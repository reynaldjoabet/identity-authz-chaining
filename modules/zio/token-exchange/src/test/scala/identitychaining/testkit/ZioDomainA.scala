package identitychaining.testkit

import zio.UIO

import identitychaining.core.domain.keys.KeySource
import identitychaining.core.inmemory.StaticKeyResolutionService
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.TestValues.*
import identitychaining.testkit.ZioClients.*
import identitychaining.tokenexchange.config.{SelfIssuedAccessTokenConfig, TokenExchangeConfig}
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.persistence.InMemoryTargetDomainRepository
import identitychaining.tokenexchange.service.{
  ClaimsTranscriptionService,
  JwtAuthorizationGrantIssuanceService,
  SelfIssuedAccessTokenValidationService,
  TokenExchangeService
}

/** The AS of domain A, wired as in production, with `client-a` registered and domain B as its target. */
object ZioDomainA {

  def tokenExchangeService(
      config: TokenExchangeConfig = tokenExchangeConfig,
      targets: List[TargetDomain] = List(targetB),
      transcription: ClaimsTranscriptionService = ClaimsTranscriptionService.forwardConfigured
  ): UIO[TokenExchangeService] =
    clientsAt(aIssuer, aTokenEndpoint).map { clients =>
      TokenExchangeService(
        config,
        clients,
        valid(InMemoryTargetDomainRepository(targets)),
        SelfIssuedAccessTokenValidationService(
          SelfIssuedAccessTokenConfig(aIssuer, KeySource.Static(jwks(aKey))),
          StaticKeyResolutionService
        ),
        transcription,
        JwtAuthorizationGrantIssuanceService(config, signingKey(aKey))
      )
    }
}
