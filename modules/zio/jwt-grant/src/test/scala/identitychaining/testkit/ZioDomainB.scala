package identitychaining.testkit

import zio.UIO

import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.core.service.KeyResolutionService
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.persistence.InMemoryTrustedDomainRepository
import identitychaining.jwtgrant.service.{
  AccessTokenService,
  AuthorizationPolicyService,
  JwtAccessTokenIssuanceService,
  JwtAuthorizationGrantValidationService,
  SubjectTranscriptionService
}
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.TestValues.*
import identitychaining.testkit.ZioClients.*

/** The AS of domain B, wired as in production, trusting domain A and with `client-a` registered. */
object ZioDomainB {

  def accessTokenService(
      config: JwtAuthorizationGrantConfig = jwtAuthorizationGrantConfig,
      domains: List[TrustedDomain] = List(trustedA),
      subjects: SubjectTranscriptionService = SubjectTranscriptionService.namespaced,
      keys: KeyResolutionService = StaticKeyResolutionService
  ): UIO[AccessTokenService] =
    clientsAt(bIssuer, bTokenEndpoint).zipWith(InMemoryReplayProtectionService.make) { (clients, replay) =>
      AccessTokenService(
        config,
        clients,
        JwtAuthorizationGrantValidationService(
          config,
          valid(InMemoryTrustedDomainRepository(domains)),
          keys,
          replay
        ),
        subjects,
        AuthorizationPolicyService.domainLimits,
        JwtAccessTokenIssuanceService(config, signingKey(bKey))
      )
    }
}
