package identitychaining.zio.testkit

import zio.UIO

import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.TestValues.*
import identitychaining.zio.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.zio.core.service.KeyResolutionService
import identitychaining.zio.jwtgrant.persistence.InMemoryTrustedDomainRepository
import identitychaining.zio.jwtgrant.service.{
  AccessTokenService,
  AuthorizationPolicyService,
  JwtAccessTokenIssuanceService,
  JwtAuthorizationGrantValidationService,
  SubjectTranscriptionService
}
import identitychaining.zio.testkit.ZioClients.*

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
